#include <algorithm>
#include <chrono>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <unordered_map>

#include "aes.hpp"
#include "alloc.hpp"
#include "HttpRequest.hpp"
#include "json.hpp"
#include "memGuard.hpp"
#include "Pattern.hpp"
#include "Process.hpp"
#include "ProcessHandle.hpp"
#include "string.hpp"

using namespace soup;

constexpr size_t look_back_size = 4096;
constexpr size_t look_ahead_size = 4096;
constexpr size_t max_alloc_scan_size = 256ULL * 1024 * 1024;

static const uint8_t key[16] = { 76, 69, 79, 45, 65, 76, 69, 67, 9, 69, 79, 45, 65, 76, 69, 67 };
static const uint8_t iv[16] = { 49, 50, 70, 71, 66, 51, 54, 45, 76, 69, 51, 45, 113, 61, 57, 0 };

[[nodiscard]] std::string newAuthzScan(const ProcessHandle& mod) {
    const auto start = std::chrono::steady_clock::now();

    constexpr std::string_view build_label_key = "\"BuildLabel\":";
    constexpr std::string_view nonce_prefix = "\"Nonce\":";
    constexpr std::string_view id_prefix = "\"id\":\"";

    void* local_alloc = nullptr;
    size_t local_cap = 0;
    std::string nonce;

    for (const auto& ai : mod.getAllocations()) {
        if (ai.range.size == 0 || ai.range.size > max_alloc_scan_size || (ai.allowed_access & memGuard::ACC_READ) == 0) {
            continue;
        }

        if (ai.range.size > local_cap) {
            if (local_alloc) {
                soup::free(local_alloc);
                local_alloc = nullptr;
                local_cap = 0;
            }
            local_alloc = soup::malloc(ai.range.size);
            if (!local_alloc) {
                continue;
            }
            local_cap = ai.range.size;
        }

        const size_t bytes_read = mod.externalRead(ai.range.base, local_alloc, ai.range.size);
        if (bytes_read < nonce_prefix.size()) {
            continue;
        }

        const std::string_view data(static_cast<const char*>(local_alloc), bytes_read);
        size_t offset = data.find(nonce_prefix);
        if (offset == std::string_view::npos) {
            continue;
        }

        if (data.find(build_label_key) == std::string_view::npos) {
            continue;
        }

        while (offset != std::string_view::npos) {
            const size_t region_start = (offset > look_back_size) ? (offset - look_back_size) : 0;
            const size_t region_end = (bytes_read - offset > look_ahead_size) ? (offset + look_ahead_size) : bytes_read;
            const std::string_view data_block = data.substr(region_start, region_end - region_start);

            if (data_block.find(build_label_key) != std::string_view::npos) {
                size_t nonce_idx = (offset - region_start) + nonce_prefix.size();
                nonce.clear();
                while (nonce_idx < data_block.size() && data_block[nonce_idx] != ',' && data_block[nonce_idx] != '}') {
                    if (string::isNumberChar(data_block[nonce_idx])) {
                        nonce.push_back(data_block[nonce_idx]);
                    }
                    ++nonce_idx;
                }

                const size_t id_pos = data_block.find(id_prefix);
                std::string_view id_view;
                if (id_pos != std::string_view::npos) {
                    const size_t id_start = id_pos + id_prefix.size();
                    const size_t id_end = data_block.find('"', id_start);
                    if (id_end != std::string_view::npos) {
                        id_view = data_block.substr(id_start, id_end - id_start);
                    }
                }

                if (!id_view.empty() && !nonce.empty()) {
                    std::string authz;
                    authz.reserve(11 + id_view.size() + 7 + nonce.size());
                    authz.append("?accountId=");
                    authz.append(id_view);
                    authz.append("&nonce=");
                    authz.append(nonce);

                    if (local_alloc) {
                        soup::free(local_alloc);
                    }
                    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - start
                    ).count();
                    std::cout << "Authz found (" << elapsed_ms << "ms.)" << std::endl;
                    return authz;
                }
            }

            offset = data.find(nonce_prefix, offset + nonce_prefix.size());
        }
    }

    if (local_alloc) {
        soup::free(local_alloc);
    }
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start
    ).count();
    std::cout << "Authz not found (" << elapsed_ms << "ms.)" << std::endl;
    return {};
}

[[nodiscard]] std::string legacyAuthzScan(const ProcessHandle& mod) {
    const auto start = std::chrono::steady_clock::now();

    std::unordered_map<std::string, int> candidates{};
    candidates.reserve(16);
    const auto pattern = Pattern("3F 61 63 63 6F 75 6E 74 49 64 3D"); // ?accountId=

    for (const auto& ai : mod.getAllocations()) {
        if (ai.range.size == 0 || ai.range.size > max_alloc_scan_size || (ai.allowed_access & memGuard::ACC_READ) == 0) {
            continue;
        }
        if (auto res = mod.externalScan(ai.range, pattern)) {
            res = res.add(11);

            char accountId[24];
            mod.externalRead(res, accountId, 24);
            res = res.add(24);

            res = res.add(7); // &nonce=

            char nonce_buf[32];
            const size_t nonce_read = mod.externalRead(res, nonce_buf, sizeof(nonce_buf));

            std::string candidate;
            candidate.reserve(11 + 24 + 7 + nonce_read);
            candidate.append("?accountId=");
            candidate.append(accountId, 24);
            candidate.append("&nonce=");

            bool hit_non_digit = false;
            for (size_t i = 0; i < nonce_read; ++i) {
                if (!string::isNumberChar(nonce_buf[i])) {
                    hit_non_digit = true;
                    break;
                }
                candidate.push_back(nonce_buf[i]);
            }

            if (!hit_non_digit && nonce_read == sizeof(nonce_buf)) {
                auto extra_pos = res.add(sizeof(nonce_buf));
                while (true) {
                    const char c = mod.externalRead<char>(extra_pos);
                    if (!string::isNumberChar(c)) {
                        break;
                    }
                    candidate.push_back(c);
                    extra_pos = extra_pos.add(1);
                }
            }

            if (auto e = candidates.find(candidate); e != candidates.end()) {
                if (++e->second == 3) {
                    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now() - start
                    ).count();
                    std::cout << "Authz found (" << elapsed_ms << "ms.)" << std::endl;
                    return candidate;
                }
            } else {
                candidates.emplace(std::move(candidate), 1);
            }
        }
    }

    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - start
    ).count();
    std::cout << "Authz not found (" << elapsed_ms << "ms.)" << std::endl;
    return {};
}

int pauseAndExit(int code, const char* msg = nullptr) {
    if (msg) {
        std::cout << msg << std::endl;
    }
    std::cout << std::endl;
    std::cout << "Press Enter to continue..." << std::endl;
    std::cin.get();
    return code;
}

bool saveFile(const std::string& file_name, const std::string& data) {
    try {
        std::ofstream ofs(file_name, std::ios::binary);
        if (!ofs) {
            std::cerr << "Error: Could not save " << file_name << std::endl;
            return false;
        }
        ofs.write(data.data(), static_cast<std::streamsize>(data.size()));
        if (!ofs.good()) {
            std::cerr << "Error: Could not save " << file_name << std::endl;
            return false;
        }
        std::cout << "Saved " << file_name << " to working directory." << std::endl;
        return true;
    } catch (const std::exception& e) {
        std::cerr << "Error: Could not save " << file_name << " " << e.what() << std::endl;
        return false;
    }
}

int main() {
    const auto program_start = std::chrono::steady_clock::now();

    auto proc = Process::get("Warframe.x64.exe");

#if !SOUP_WINDOWS
    if (!proc) {
        proc = Process::get("Warframe.x64.ex");
    }
#endif
    if (!proc) {
        return pauseAndExit(1, "Warframe process not found");
    }

    auto mod = proc->open();
    SOUP_IF_UNLIKELY (!mod) {
        return pauseAndExit(2, "Failed to open process.");
    }

    std::string authz = newAuthzScan(*mod);

    SOUP_IF_UNLIKELY (authz.empty()) {
        std::cout << "Failed to get Authz from new scan. Trying legacy scan." << std::endl;
        authz = legacyAuthzScan(*mod);
    }

    SOUP_IF_UNLIKELY (authz.empty()) {
        return pauseAndExit(3, "Failed to find authz with legacy scan. Exiting...");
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
            return pauseAndExit(5, "Request to OpenWF server failed.");
        }

        inventory = std::move(res->body);
        auto owf_inventory_jr = json::decode(inventory);
        SOUP_IF_UNLIKELY (!owf_inventory_jr) {
            return pauseAndExit(6, "Received an invalid response from OpenWF server.");
        }

        inventory_jr = std::move(owf_inventory_jr);

        std::cout << "Downloading ship from OpenWF api..." << std::endl;
        hr = HttpRequest(local_api, ship_endpoint);
        hr.use_tls = false;
        res = hr.execute();
        SOUP_IF_UNLIKELY (!res) {
            return pauseAndExit(7, "Request to OpenWF server failed.");
        }

        ship = std::move(res->body);

        auto local_ship_jr = json::decode(ship);
        SOUP_IF_UNLIKELY (!local_ship_jr) {
            return pauseAndExit(8, "Received an invalid response from OpenWF server.");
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

    const auto total_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - program_start
    ).count();
    std::cout << "Done in (" << total_ms << "ms.)" << std::endl;

    return pauseAndExit(0);
}