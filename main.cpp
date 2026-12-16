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

void pauseConsole() {
    std::cout << std::endl;
    std::cout << "Press Enter to continue..." << std::endl;
    std::cin.get();
}

bool saveFile(const std::string& file_name, const std::string& data) {
    try {
        string::toFile(file_name, data);
        std::cout << "Saved " << file_name << " to working directory." << std::endl;
        return true;
    } catch (const std::exception& e) {
        std::cerr << "Error: Could not save " << file_name << " " << e.what() << std::endl;
        return false;
    }
}

int main() {
    auto proc = Process::get("Warframe.x64.exe");
    if (!proc) {
        std::cout << "Warframe process not found" << std::endl;
        pauseConsole();
        return 1;
    }

    auto mod = proc->open();
    SOUP_IF_UNLIKELY (!mod) {
        std::cout << "Failed to open process." << std::endl;
        pauseConsole();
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
        pauseConsole();
        return 3;
    }

    std::cout << authz << std::endl;

    const std::string wf_api = "api.warframe.com";
    const std::string local_api = "localhost";
    const std::string inventory_endpoint = "/api/inventory.php" + authz;
    const std::string ship_endpoint = "/api/getShip.php" + authz;
    
    bool try_openwf_api = false;
    bool try_download_ship = true;
    std::string inventory;
    std::string ship;
    HttpRequest hr;
    UniquePtr<JsonNode> inventory_jr;
    UniquePtr<JsonNode> ship_jr;
    Optional<soup::HttpResponse> res;
    
    std::cout << "Downloading inventory..." << std::endl;
    hr = HttpRequest(wf_api, inventory_endpoint);
    res = hr.execute();
    SOUP_IF_UNLIKELY (!res) {
        std::cout << "Request to Warframe server failed." << std::endl;
        try_openwf_api = true;
        try_download_ship = false;
    } else {
        inventory = std::move(res->body);
        auto wf_inventory_jr = json::decode(inventory);
        SOUP_IF_UNLIKELY (!wf_inventory_jr) {
            std::cout << "Received an invalid response from Warframe server." << std::endl;
            try_openwf_api = true;
        } else {
            inventory_jr = std::move(wf_inventory_jr);
        }
        
        SOUP_IF_LIKELY (try_download_ship && !try_openwf_api) {
            std::cout << "Downloading ship..." << std::endl;
            hr = HttpRequest(wf_api, ship_endpoint);
            res = hr.execute();
            SOUP_IF_UNLIKELY (!res) {
                std::cout << "Request to Warframe server failed." << std::endl;
                try_openwf_api = true;
            } else {
                ship = std::move(res->body);
                auto wf_ship_jr = json::decode(ship);
                SOUP_IF_UNLIKELY (!wf_ship_jr) {
                    std::cout << "Received an invalid response from Warframe server." << std::endl;
                    try_openwf_api = true;
                } else {
                    ship_jr = std::move(wf_ship_jr);
                }
            }
        }

    }

    SOUP_IF_UNLIKELY (try_openwf_api) {
        std::cout << "Will try OpenWF server." << std::endl;
        std::cout << "Downloading inventory from OpenWF api..." << std::endl;
        hr = HttpRequest(local_api, inventory_endpoint);
        hr.use_tls = false;
        res = hr.execute();

        SOUP_IF_UNLIKELY (!res) {
            std::cout << "Request to OpenWF server failed." << std::endl;
            pauseConsole();
            return 5;
        }

        inventory = std::move(res->body);
        auto owf_inventory_jr = json::decode(inventory);
        SOUP_IF_UNLIKELY (!owf_inventory_jr) {
            std::cout << "Received an invalid response from OpenWF server." << std::endl;
            pauseConsole();
            return 6;
        }
        
        inventory_jr = std::move(owf_inventory_jr);

        std::cout << "Downloading ship from OpenWF api..." << std::endl;
        hr = HttpRequest(local_api, ship_endpoint);
        hr.use_tls = false;
        res = hr.execute();
        SOUP_IF_UNLIKELY (!res) {
            std::cout << "Request to OpenWF server failed." << std::endl;
            pauseConsole();
            return 7;
        }

        ship = std::move(res->body);

        auto local_ship_jr = json::decode(ship);
        SOUP_IF_UNLIKELY (!local_ship_jr) {
            std::cout << "Received an invalid response from OpenWF server." << std::endl;
            pauseConsole();
            return 8;
        }
        ship_jr = std::move(local_ship_jr);
    }

    std::string inventory_file = "inventory.json";
    std::string aleca_inventory_file = "lastData.dat";
    std::string ship_file = "ship.json";

    saveFile(inventory_file, inventory_jr->encodePretty());
    saveFile(ship_file, ship_jr->encodePretty());
    aes::pkcs7Pad(inventory);
    aes::cbcEncrypt(
        reinterpret_cast<uint8_t*>(inventory.data()),
        inventory.size(),
        key,
        16,
        iv
    );

    saveFile(aleca_inventory_file, inventory);
    pauseConsole();
    return 0;
}