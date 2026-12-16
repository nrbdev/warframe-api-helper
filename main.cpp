#include <cstdint>
#include <iostream>
#include <string>
#include <unordered_map>

#include "aes.hpp"
#include "alloc.hpp"
#include "HttpRequest.hpp"
#include "json.hpp"
#include "Pattern.hpp"
#include "Process.hpp"
#include "ProcessHandle.hpp"
#include "string.hpp"

using namespace soup;

constexpr size_t look_back_size = 4096;
constexpr size_t look_ahead_size = 4096;
const std::string pause_message = "Press Enter to continue...";

static const uint8_t key[16] = { 76, 69, 79, 45, 65, 76, 69, 67, 9, 69, 79, 45, 65, 76, 69, 67 };
static const uint8_t iv[16] = { 49, 50, 70, 71, 66, 51, 54, 45, 76, 69, 51, 45, 113, 61, 57, 0 };

[[nodiscard]] std::string get_json_value(const std::string& data_block, const std::string& key) {
    size_t pos = data_block.find(key);
    if (pos == std::string::npos) {
        return "";
    }

    pos = data_block.find(':', pos + key.size());
    if (pos == std::string::npos) {
        return "";
    }

    ++pos;
    while (pos < data_block.size() && string::isSpace(data_block[pos])) {
        ++pos;
    }
    if (pos >= data_block.size()) {
        return "";
    }

    auto node = json::decode(data_block.data() + pos, data_block.size() - pos);
    if (!node) {
        return "";
    }

    if (node->isStr()) {
        return node->asStr().value;
    }
    if (node->isInt()) {
        return std::to_string(node->asInt().value);
    }
    return "";
}

static void newAuthzScan(const ProcessHandle& mod, std::string& authz) {
    authz.clear();

    const std::string build_label_key = "\"BuildLabel\":";
    const std::string nonce_key = "\"Nonce\"";
    const std::string id_key = "\"id\"";

    for (const auto& ai : mod.getAllocations()) {
        if (ai.range.size == 0) {
            continue;
        }

        void* local_alloc = soup::malloc(ai.range.size);
        const size_t bytes_read = mod.externalRead(ai.range.base, local_alloc, ai.range.size);
        if (bytes_read == 0) {
            soup::free(local_alloc);
            continue;
        }

        const std::string data(static_cast<const char*>(local_alloc), bytes_read);
        if (data.find(build_label_key) == std::string::npos) {
            soup::free(local_alloc);
            continue;
        }

        size_t search_pos = 0;
        while (true) {
            const size_t offset = data.find(nonce_key, search_pos);
            if (offset == std::string::npos) {
                break;
            }

            const size_t region_start = (offset > look_back_size) ? (offset - look_back_size) : 0;
            const size_t region_end = (bytes_read - offset > look_ahead_size) ? (offset + look_ahead_size) : bytes_read;
            const std::string data_block = data.substr(region_start, region_end - region_start);

            if (data_block.find(build_label_key) != std::string::npos) {
                const std::string id = get_json_value(data_block, id_key);
                const std::string nonce = get_json_value(data_block, nonce_key);
                if (!id.empty() && !nonce.empty()) {
                    authz = string::join({ "?accountId=", id, "&nonce=", nonce }, "");
                    soup::free(local_alloc);
                    return;
                }
            }

            search_pos = offset + nonce_key.size();
        }

        soup::free(local_alloc);
    }
}

static void legacyAuthzScan(const ProcessHandle& mod, std::string& authz) {
    authz.clear();

    std::unordered_map<std::string, int> candidates{};
    const auto pattern = Pattern("3F 61 63 63 6F 75 6E 74 49 64 3D"); // ?accountId=
    for (const auto& ai : mod.getAllocations()) {
        if (auto res = mod.externalScan(ai.range, pattern)) {
            res = res.add(11);

            char accountId[24];
            mod.externalRead(res, accountId, 24);
            res = res.add(24);

            res = res.add(7); // &nonce=

            std::string candidate = "?accountId=" + std::string(accountId, 24) + "&nonce=";
            char c;
            do {
                c = mod.externalRead<char>(res);
                res = res.add(1);
            } while (string::isNumberChar(c) && (candidate.push_back(c), true));

            if (auto e = candidates.find(candidate); e != candidates.end()) {
                if (++e->second == 3) {
                    authz = std::move(candidate);
                    return;
                }
            } else {
                candidates.emplace(candidate, 1);
            }
        }
    }
}

int main() {
    auto proc = Process::get("Warframe.x64.exe");
    if (!proc) {
        std::cout << "Warframe process not found" << std::endl;
        std::cout << pause_message << std::endl;
        std::cin.get();
        return 1;
    }

    auto mod = proc->open();
    SOUP_IF_UNLIKELY (!mod) {
        std::cout << "Failed to open process." << std::endl;
        std::cout << pause_message << std::endl;
        std::cin.get();
        return 2;
    }

    std::string authz;
    newAuthzScan(*mod, authz);

    SOUP_IF_UNLIKELY (authz.empty()) {
        std::cout << "Failed to get Authz from new scan. Trying legacy scan." << std::endl;
        legacyAuthzScan(*mod, authz);
    }

    SOUP_IF_UNLIKELY (authz.empty()) {
        std::cout << "Failed to find authz." << std::endl;
        std::cout << pause_message << std::endl;
        std::cin.get();
        return 3;
    }

    std::cout << authz << std::endl;

    std::cout << "Downloading inventory..." << std::endl;
    const std::string request_path = "/api/inventory.php" + authz;

    
    bool try_openwf_api = false;
    std::string inventory;
    HttpRequest hr;
    UniquePtr<JsonNode> jr;
    Optional<soup::HttpResponse> res;
    
    hr = HttpRequest("mobile.warframe.com", request_path);
    res = hr.execute();
    SOUP_IF_UNLIKELY (!res) {
        std::cout << "Request to Warframe server failed." << std::endl;
        try_openwf_api = true;
    } else {
        inventory = std::move(res->body);
        auto wf_jr = json::decode(inventory);
        SOUP_IF_UNLIKELY (!wf_jr) {
            std::cout << "Received an invalid response from Warframe server." << std::endl;
            try_openwf_api = true;
        } else {
            jr = std::move(wf_jr);
        }
    }

    SOUP_IF_UNLIKELY (try_openwf_api) {
        std::cout << "Will try OpenWF server." << std::endl;
        hr = HttpRequest("localhost", request_path);
        hr.use_tls = false;
        res = hr.execute();

        SOUP_IF_UNLIKELY (!res) {
            std::cout << "Request to OpenWF server failed." << std::endl;
            std::cout << pause_message << std::endl;
            std::cin.get();
            return 5;
        }

        inventory = std::move(res->body);
        auto owf_jr = json::decode(inventory);
        SOUP_IF_UNLIKELY (!owf_jr) {
            std::cout << "Received an invalid response from OpenWF server." << std::endl;
            std::cout << pause_message << std::endl;
            std::cin.get();
            return 6;
        } else {
            jr = std::move(owf_jr);
        }
    }

    string::toFile("inventory.json", jr->encodePretty());

    aes::pkcs7Pad(inventory);
    aes::cbcEncrypt(
        reinterpret_cast<uint8_t*>(inventory.data()),
        inventory.size(),
        key,
        16,
        iv
    );
    string::toFile("lastData.dat", inventory);

    std::cout << "Saved to inventory.json & lastData.dat in working directory." << std::endl;
    std::cout << pause_message << std::endl;
    std::cin.get();
    return 0;
}