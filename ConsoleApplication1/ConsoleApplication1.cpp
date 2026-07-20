#define CURL_STATICLIB
#define SODIUM_STATIC
#define _CRT_SECURE_NO_WARNINGS

#include <windows.h>
#include <iostream>
#include <fstream>
#include <string>
#include <thread>
#include <vector>
#include <atomic>
#include <chrono>
#include <mutex>
#include <shellapi.h>
#include <tlhelp32.h>
#include <winhttp.h>
#include <regex>
#include <random>
#include <sstream>
#include <iomanip>
#include <sddl.h>

#pragma comment(lib, "winhttp.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "library_x64.lib")
#pragma comment(lib, "libcurl.lib")
#pragma comment(lib, "libsodium.lib")
#pragma comment(lib, "zlib.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "wldap32.lib")
#pragma comment(lib, "normaliz.lib")

#include "auth.hpp"
#include "skStr.h"

// Global Variables
std::atomic<bool> shutdown_event(false);
std::atomic<bool> bypass_running(false);
std::atomic<bool> g_auto_gateway(false);
std::atomic<bool> g_auto_vgm(false);
std::wstring g_region = L"eu";
std::atomic<bool> g_keepalive_paused(false);
std::atomic<bool> g_suppress_restart(false);
std::atomic<bool> stopped_once(false);
std::atomic<bool> g_force_restart(false);
std::atomic<void*> g_current_pipe(nullptr);

std::mutex g_log_mtx;
std::mutex g_hosts_mtx;
std::mutex g_session;

std::ofstream g_log_file;
COORD g_timer_coord = { 0, 0 };
bool g_timer_coord_set = false;
bool DAT_1401761a8 = true; // Timer display active flag
std::chrono::steady_clock::time_point g_session_start_time = std::chrono::steady_clock::now();

HANDLE g_vanguard_mutex = nullptr;
HANDLE g_vanguard_shared_memory = nullptr;
HANDLE g_vgm_lock_handle = INVALID_HANDLE_VALUE;

// Reconstructed Global State from SUPERVISOR.c
std::string g_first_jwt = "";            // DAT_140176110
std::string g_last_jwt = "";             // DAT_1401760f0
std::string g_current_jwt = "";          // DAT_1401761b0
std::string g_saved_jwt = "";            // DAT_140176088
std::string g_saved_sid = "";            // DAT_1401760a8
std::string g_auth_token = "";           // DAT_1401760c8
std::string g_cached_gateway_payload = ""; // DAT_140176138
std::string g_gateway_post_payload = "";   // DAT_140176158

std::chrono::steady_clock::time_point g_last_gateway_time; // DAT_140176130
std::chrono::steady_clock::time_point g_last_attempt_time; // _DAT_140176198
std::chrono::steady_clock::time_point g_gateway_backoff_until; // _DAT_140176190
std::chrono::steady_clock::time_point g_first_post_time; // DAT_1401761a0
std::chrono::steady_clock::time_point g_saved_jwt_time; // _DAT_1401760e8
std::chrono::steady_clock::time_point g_last_refresh_time; // _DAT_140176188

int g_gateway_status_code = 0; // DAT_1401761f0
int g_auth_ack_count = 0;      // DAT_1401761f4
long long g_game_count = 0;    // DAT_140176180

std::atomic<bool> g_gateway_in_progress(false); // DAT_140176178

const int kGateway429BackoffMin = 15; // 15 seconds backoff
const std::vector<std::string> g_vgc_domains = {
    "na.vg.ac.pvp.net",
    "eu.vg.ac.pvp.net",
    "eu2.vg.ac.pvp.net",
    "br.vg.ac.pvp.net",
    "latam.vg.ac.pvp.net",
    "kr.vg.ac.pvp.net",
    "ap.vg.ac.pvp.net"
};

std::string get_sid_from_file(const std::string& lockfile_path) {
    std::ifstream file(lockfile_path);
    if (!file.is_open()) return "";
    std::string content;
    std::getline(file, content);
    file.close();
    size_t pos1 = content.find(':');
    if (pos1 == std::string::npos) return "";
    size_t pos2 = content.find(':', pos1 + 1);
    if (pos2 == std::string::npos) return "";
    size_t pos3 = content.find(':', pos2 + 1);
    if (pos3 == std::string::npos) return "";
    size_t pos4 = content.find(':', pos3 + 1);
    if (pos4 == std::string::npos) return content.substr(pos3 + 1);
    return content.substr(pos3 + 1, pos4 - pos3 - 1);
}

// Function Declarations
void print_colored(const std::string& text, int color);
void say(const std::string& text, int color);
void say_ok(const std::string& text);
void say_warn(const std::string& text);
void say_err(const std::string& text);

void lock_vgm_file();
void unlock_vgm_file();

std::string get_exe_dir();
std::string ts_now();
void set_console_color(int color);
void open_log_file();
void CreateVanguardMutex();
void CreateVanguardSharedMemory();
void CloseVanguardMutex();
void CloseVanguardSharedMemory();
void delete_session_files();
void send_disconnect_message_to_pipe();
void cleanup_and_exit();
void vgm_killer_thread();
void session_timer_display_thread();
void wait_for_delete_key();
void stop_vgc_async_once();
void check_auth_rate_limit();
void modify_hosts_file(bool add_entries);
void start_keepalive_loop_once();
long long load_session_active_age();
std::pair<std::string, long long> load_session_jwt();
int calculate_next_magic(int param_1);
bool is_valorant_running();
void vgc_restart();
void vgc_take_channel();
void reset_pipe_for_new_game();
void reset_everything_to_beginning();
void run_init_animation();
bool kill_process_by_name(const wchar_t* name);
void reset_everything_to_beginning();
void auto_vgm_thread();
void save_session_active();
void save_session_jwt(const std::string& jwt);
void AcquireVanguardMutex();
void ReleaseVanguardMutex();
void extract_and_forward(char* param_1, unsigned int param_2);
bool jwt_is_usable(const std::string& token);
std::string refresh_session_jwt(bool force);
std::vector<std::string> extract_all_uuids(const unsigned char* data, unsigned int size);
void extract_jwt_sid_from_frame(const unsigned char* data, unsigned int size, std::string& out_jwt, std::string& out_sid);
std::vector<unsigned char> build_auth_ack(int magic, const std::string& uuid_str);
void pipe_write_reply(HANDLE hPipe, const std::vector<unsigned char>& reply);
bool send_to_gateway(const std::string& jwt, const std::string& extra, bool flag1, bool flag2, bool force = false);
void draw_main_ui();

// Base64 & Parsing Helper Functions
static const std::string base64_chars = 
             "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
             "abcdefghijklmnopqrstuvwxyz"
             "0123456789+/";

inline bool is_base64(unsigned char c) {
  return (isalnum(c) || (c == '+') || (c == '/'));
}

std::string base64_decode(std::string const& encoded_string) {
  size_t in_len = encoded_string.size();
  size_t i = 0;
  size_t j = 0;
  size_t in_ = 0;
  unsigned char char_array_4[4], char_array_3[3];
  std::string ret;

  while (in_len-- && ( encoded_string[in_] != '=') && is_base64(encoded_string[in_])) {
    char_array_4[i++] = encoded_string[in_]; in_++;
    if (i == 4) {
      for (i = 0; i < 4; i++)
        char_array_4[i] = (unsigned char)base64_chars.find(char_array_4[i]);

      char_array_3[0] = (char_array_4[0] << 2) + ((char_array_4[1] & 0x30) >> 4);
      char_array_3[1] = ((char_array_4[1] & 0xf) << 4) + ((char_array_4[2] & 0x3c) >> 2);
      char_array_3[2] = ((char_array_4[2] & 0x3) << 6) + char_array_4[3];

      for (i = 0; (i < 3); i++)
        ret += char_array_3[i];
      i = 0;
    }
  }

  if (i) {
    for (j = i; j < 4; j++)
      char_array_4[j] = 0;

    for (j = 0; j < 4; j++)
      char_array_4[j] = (unsigned char)base64_chars.find(char_array_4[j]);

    char_array_3[0] = (char_array_4[0] << 2) + ((char_array_4[1] & 0x30) >> 4);
    char_array_3[1] = ((char_array_4[1] & 0xf) << 4) + ((char_array_4[2] & 0x3c) >> 2);
    char_array_3[2] = ((char_array_4[2] & 0x3) << 6) + char_array_4[3];

    for (j = 0; (j < i - 1); j++) ret += char_array_3[j];
  }

  return ret;
}

std::string b64_url_decode(std::string input) {
    for (auto& c : input) {
        if (c == '-') c = '+';
        else if (c == '_') c = '/';
    }
    size_t padding = 4 - (input.size() % 4);
    if (padding < 4) {
        input.append(padding, '=');
    }
    return base64_decode(input);
}

std::string unescape_slashes(const std::string& input) {
    std::string result;
    result.reserve(input.size());
    for (size_t i = 0; i < input.size(); ++i) {
        if (input[i] == '\\' && i + 1 < input.size() && input[i + 1] == '/') {
            result += '/';
            i++;
        } else {
            result += input[i];
        }
    }
    return result;
}

std::string jstr(const std::string& json, const std::string& key) {
    std::string search_key = "\"" + key + "\"";
    size_t key_pos = json.find(search_key);
    if (key_pos == std::string::npos) {
        return "";
    }
    size_t colon_pos = json.find(':', key_pos + search_key.length());
    if (colon_pos == std::string::npos) {
        return "";
    }
    size_t open_quote = json.find('"', colon_pos + 1);
    if (open_quote == std::string::npos) {
        return "";
    }
    size_t close_quote = json.find('"', open_quote + 1);
    if (close_quote == std::string::npos) {
        return "";
    }
    return json.substr(open_quote + 1, close_quote - open_quote - 1);
}

long long jwt_claim_unix(const std::string& jwt, const std::string& claim) {
    if (jwt.empty() || claim.empty()) return 0;
    size_t first_dot = jwt.find('.');
    if (first_dot == std::string::npos) return 0;
    size_t second_dot = jwt.find('.', first_dot + 1);
    if (second_dot == std::string::npos) return 0;
    
    std::string payload_b64 = jwt.substr(first_dot + 1, second_dot - first_dot - 1);
    std::string payload = b64_url_decode(payload_b64);
    if (payload.empty()) return 0;
    
    std::string search_str = "\"" + claim + "\":";
    size_t pos = payload.find(search_str);
    if (pos == std::string::npos) return 0;
    
    pos += search_str.length();
    while (pos < payload.size() && (payload[pos] == ' ' || payload[pos] == '\t')) {
        pos++;
    }
    
    if (pos < payload.size() && isdigit(payload[pos])) {
        long long val = 0;
        while (pos < payload.size() && isdigit(payload[pos])) {
            val = val * 10 + (payload[pos] - '0');
            pos++;
        }
        return val;
    }
    
    return 0;
}

int jwt_seconds_until_exp(const std::string& jwt) {
    long long exp = jwt_claim_unix(jwt, "exp");
    if (exp < 1) {
        return 0x7fffffff;
    } else {
        auto now = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::system_clock::now().time_since_epoch()
        ).count();
        return (int)(exp - now);
    }
}

bool jwt_is_usable(const std::string& token) {
    if (token.size() <= 0x4f) return false;
    if (token.find("eyJ") != 0) return false;
    
    int exp_diff = jwt_seconds_until_exp(token);
    if (exp_diff < 120) return false;
    
    long long iat = jwt_claim_unix(token, "iat");
    if (iat < 1) return false;
    
    auto now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
    
    if (now - iat < 86401 && now + 300 >= iat) {
        return true;
    }
    return false;
}

std::string jwt_sub_claim(const std::string& jwt) {
    if (jwt.empty()) return "";
    size_t first_dot = jwt.find('.');
    if (first_dot == std::string::npos) return "";
    size_t second_dot = jwt.find('.', first_dot + 1);
    if (second_dot == std::string::npos) return "";
    
    std::string payload_b64 = jwt.substr(first_dot + 1, second_dot - first_dot - 1);
    std::string payload = b64_url_decode(payload_b64);
    if (payload.empty()) return "";
    
    std::regex sub_re("\"sub\"\\s*:\\s*\"([^\"]+)");
    std::smatch m;
    if (std::regex_search(payload, m, sub_re)) {
        return m[1].str();
    }
    return "";
}

std::string jwt_jti_claim(const std::string& jwt) {
    if (jwt.empty()) return "";
    size_t first_dot = jwt.find('.');
    if (first_dot == std::string::npos) return "";
    size_t second_dot = jwt.find('.', first_dot + 1);
    if (second_dot == std::string::npos) return "";
    
    std::string payload_b64 = jwt.substr(first_dot + 1, second_dot - first_dot - 1);
    std::string payload = b64_url_decode(payload_b64);
    if (payload.empty()) return "";
    
    std::regex jti_re("\"jti\"\\s*:\\s*\"([^\"]+)");
    std::smatch m;
    if (std::regex_search(payload, m, jti_re)) {
        return m[1].str();
    }
    return "";
}

bool jwt_same_account(const std::string& jwt1, const std::string& jwt2) {
    if (jwt1.empty() || jwt2.empty()) return true;
    std::string sub1 = jwt_sub_claim(jwt1);
    std::string sub2 = jwt_sub_claim(jwt2);
    if (!sub1.empty() && !sub2.empty()) {
        return sub1 == sub2;
    }
    return jwt1 == jwt2;
}

int score_jwt_candidate(const std::string& candidate, const std::string& baseline) {
    if (!jwt_is_usable(candidate)) {
        return -1;
    }
    int score = 10;
    if (!baseline.empty()) {
        if (jwt_same_account(candidate, baseline)) {
            score = 210;
        } else {
            return -1;
        }
    }
    
    int exp_diff = jwt_seconds_until_exp(candidate);
    if (exp_diff > 0 && exp_diff < 36000) {
        score += exp_diff / 60;
    }
    
    if (candidate.find("valo") != std::string::npos) {
        score += 5;
    }
    
    return score;
}

// Memory Scanner Implementation
DWORD find_process_pid(const wchar_t* process_name) {
    DWORD pid = 0;
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe;
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(hSnapshot, &pe)) {
            do {
                if (_wcsicmp(pe.szExeFile, process_name) == 0) {
                    pid = pe.th32ProcessID;
                    break;
                }
            } while (Process32NextW(hSnapshot, &pe));
        }
        CloseHandle(hSnapshot);
    }
    return pid;
}

std::string scan_jwt_in_process(HANDLE hProcess) {
    std::string best_jwt = "";
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    
    unsigned char* addr = (unsigned char*)si.lpMinimumApplicationAddress;
    unsigned char* max_addr = (unsigned char*)si.lpMaximumApplicationAddress;
    
    std::vector<unsigned char> buffer;
    
    while (addr < max_addr) {
        MEMORY_BASIC_INFORMATION mbi;
        if (VirtualQueryEx(hProcess, addr, &mbi, sizeof(mbi)) == 0) {
            break;
        }
        
        if (mbi.State == MEM_COMMIT && 
            (mbi.Protect & (PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) &&
            !(mbi.Protect & (PAGE_NOACCESS | PAGE_GUARD)) &&
            mbi.RegionSize > 0 && mbi.RegionSize < 0x4000001) {
            
            buffer.resize(mbi.RegionSize);
            SIZE_T bytesRead = 0;
            if (ReadProcessMemory(hProcess, mbi.BaseAddress, buffer.data(), mbi.RegionSize, &bytesRead) && bytesRead >= 100) {
                for (size_t i = 0; i + 100 < bytesRead; ++i) {
                    if (buffer[i] == 'e' && buffer[i+1] == 'y' && buffer[i+2] == 'J') {
                        size_t j = i + 3;
                        int dots = 0;
                        bool valid = true;
                        while (j < bytesRead && (j - i < 0xfff)) {
                            unsigned char c = buffer[j];
                            if (c == '.') {
                                dots++;
                                if (dots > 2) {
                                    break;
                                }
                            } else if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) {
                                valid = false;
                                break;
                            }
                            j++;
                        }
                        if (dots == 2 && (j - i > 100) && valid) {
                            std::string candidate((char*)&buffer[i], j - i);
                            if (candidate.size() > best_jwt.size()) {
                                best_jwt = candidate;
                            }
                            i = j - 1;
                        }
                    }
                }
            }
        }
        addr = (unsigned char*)mbi.BaseAddress + mbi.RegionSize;
    }
    return best_jwt;
}

std::string scan_process_jwt_by_name(const std::wstring& process_name) {
    DWORD pid = find_process_pid(process_name.c_str());
    if (pid == 0) return "";
    HANDLE hProcess = OpenProcess(PROCESS_VM_READ | PROCESS_QUERY_INFORMATION, FALSE, pid);
    if (!hProcess) return "";
    std::string jwt = scan_jwt_in_process(hProcess);
    CloseHandle(hProcess);
    return jwt;
}

std::string refresh_session_jwt(bool force) {
    auto now = std::chrono::steady_clock::now();
    if (!force) {
        std::lock_guard<std::mutex> lock(g_session);
        auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - g_last_refresh_time).count();
        if (elapsed <= 44 && !g_saved_jwt.empty()) {
            return g_saved_jwt;
        }
    }
    
    {
        std::lock_guard<std::mutex> lock(g_session);
        g_last_refresh_time = now;
    }
    
    std::string baseline = "";
    {
        std::lock_guard<std::mutex> lock(g_session);
        baseline = g_saved_jwt.empty() ? g_current_jwt : g_saved_jwt;
    }
    
    std::string best_token = "";
    int highest_score = -1;
    
    auto evaluate_candidate = [&](const std::string& candidate) {
        int score = score_jwt_candidate(candidate, baseline);
        if (score > highest_score) {
            highest_score = score;
            best_token = candidate;
        }
    };
    
    evaluate_candidate(scan_process_jwt_by_name(L"vgc.exe"));
    evaluate_candidate(scan_process_jwt_by_name(L"VALORANT-Win64-Shipping.exe"));
    evaluate_candidate(scan_process_jwt_by_name(L"RiotClientServices.exe"));
    evaluate_candidate(scan_process_jwt_by_name(L"Riot Client.exe"));
    
    return best_token;
}

// Named Pipe Frame Parsing & Helpers
std::vector<std::string> extract_all_uuids(const unsigned char* data, unsigned int size) {
    std::vector<std::string> uuids;
    if (!data || size < 16) return uuids;
    
    std::string filtered(size, ' ');
    for (unsigned int i = 0; i < size; ++i) {
        if (data[i] > 0x1f && data[i] < 0x7f) {
            filtered[i] = (char)data[i];
        }
    }
    
    std::regex uuid_re("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    auto begin = std::sregex_iterator(filtered.begin(), filtered.end(), uuid_re);
    auto end = std::sregex_iterator();
    for (auto it = begin; it != end; ++it) {
        uuids.push_back(it->str());
    }
    return uuids;
}

void extract_jwt_sid_from_frame(const unsigned char* data, unsigned int size, std::string& out_jwt, std::string& out_sid) {
    out_jwt.clear();
    out_sid.clear();
    if (!data || size < 16) return;
    
    std::string filtered(size, ' ');
    for (unsigned int i = 0; i < size; ++i) {
        if (data[i] > 0x1f && data[i] < 0x7f) {
            filtered[i] = (char)data[i];
        }
    }
    
    std::regex jwt_re("(eyJ[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,})");
    std::regex sid_re("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    std::regex auth_token_re("([A-Za-z0-9+/=]{100,})");
    
    std::smatch m;
    if (std::regex_search(filtered, m, jwt_re)) {
        out_jwt = m[1].str();
    }
    
    auto begin = std::sregex_iterator(filtered.begin(), filtered.end(), sid_re);
    auto end = std::sregex_iterator();
    for (auto it = begin; it != end; ++it) {
        out_sid = it->str();
    }
    
    if (std::regex_search(filtered, m, auth_token_re)) {
        std::lock_guard<std::mutex> lock(g_session);
        g_auth_token = m[1].str();
        say_ok("AUTH_TOKEN captured (length: " + std::to_string(g_auth_token.length()) + ")");
    }
}

void extract_and_forward(char *param_1, unsigned int param_2) {
    if (param_1 == nullptr || param_2 == 0 || *param_1 == 'e') {
        return;
    }
    
    std::string filtered(param_2, ' ');
    for (unsigned int i = 0; i < param_2; ++i) {
        if (param_1[i] > 0x1f && param_1[i] < 0x7f) {
            filtered[i] = param_1[i];
        }
    }
    
    std::regex jwt_re("(eyJ[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,}\\.[A-Za-z0-9_\\-]{10,})");
    std::regex sid_re("[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}");
    
    std::smatch m;
    if (std::regex_search(filtered, m, jwt_re)) {
        std::string jwt = m[1].str();
        if (jwt_is_usable(jwt)) {
            std::string sid = "";
            auto begin = std::sregex_iterator(filtered.begin(), filtered.end(), sid_re);
            auto end = std::sregex_iterator();
            for (auto it = begin; it != end; ++it) {
                sid = it->str();
            }
            
            std::lock_guard<std::mutex> lock(g_session);
            if (g_first_jwt.empty()) {
                if (!sid.empty()) {
                    g_saved_sid = sid;
                }
                if (g_saved_jwt.empty()) {
                    g_saved_jwt = jwt;
                    g_saved_jwt_time = std::chrono::steady_clock::now();
                    say_ok("token captured (waiting for key 5)");
                }
            }
        }
    }
}

bool parse_uuid_to_guid(std::string uuid_str, GUID* guid) {
    if (!guid) return false;
    memset(guid, 0, sizeof(GUID));
    if (uuid_str.size() >= 2 && uuid_str.front() == '{' && uuid_str.back() == '}') {
        uuid_str = uuid_str.substr(1, uuid_str.size() - 2);
    }
    if (uuid_str.size() != 36) return false;
    
    unsigned int data1 = 0;
    unsigned int data2 = 0;
    unsigned int data3 = 0;
    unsigned int data4[8] = {0};
    
    int parsed = sscanf_s(uuid_str.c_str(), "%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
        &data1, &data2, &data3,
        &data4[0], &data4[1], &data4[2], &data4[3], &data4[4], &data4[5], &data4[6], &data4[7]);
        
    if (parsed == 11) {
        guid->Data1 = data1;
        guid->Data2 = (unsigned short)data2;
        guid->Data3 = (unsigned short)data3;
        for (int i = 0; i < 8; ++i) {
            guid->Data4[i] = (unsigned char)data4[i];
        }
        return true;
    }
    return false;
}

unsigned long long get_realistic_timestamp() {
    static std::random_device rd;
    static std::mt19937_64 gen(rd());
    static std::uniform_int_distribution<long long> dis(-50, 50);
    
    auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
    
    return now + dis(gen);
}

std::vector<unsigned char> build_auth_ack(int magic, const std::string& uuid_str) {
    std::vector<unsigned char> ack(0x3c, 0);
    int next_magic = magic + 1;
    *(int*)(&ack[0]) = next_magic;
    *(int*)(&ack[4]) = 0x40;
    *(int*)(&ack[8]) = 1;
    *(int*)(&ack[0x18]) = 0x18;
    
    GUID guid = {0};
    if (parse_uuid_to_guid(uuid_str, &guid)) {
        *(GUID*)(&ack[0x24]) = guid;
    }
    
    unsigned long long timestamp = get_realistic_timestamp();
    *(unsigned long long*)(&ack[0x34]) = timestamp;
    
    return ack;
}

int calculate_next_magic(int param_1) {
    static int step = -1;
    step = (step + 1) % 5;
    if (step == 4) {
        return param_1 + 5;
    }
    if (step < 5) {
        if (step == 3) {
            return param_1 + 2;
        }
        if (step < 4) {
            if (step == 2) {
                return param_1 - 1;
            }
            if (step < 3) {
                if (step == 0) {
                    return param_1 + 1;
                }
                if (step == 1) {
                    return param_1 + 3;
                }
            }
        }
    }
    return param_1 + 1;
}

void pipe_write_reply(HANDLE hPipe, const std::vector<unsigned char>& reply) {
    if (!reply.empty()) {
        DWORD written = 0;
        if (WriteFile(hPipe, reply.data(), (DWORD)reply.size(), &written, NULL)) {
            FlushFileBuffers(hPipe);
        }
    }
}

// WinHTTP Network Interfacing
std::string winhttp_post_once(const std::wstring& host, unsigned short port, const std::wstring& path, const std::string& body, const std::wstring& headers, bool secure, int* status_code) {
    std::string response;
    HINTERNET hSession = WinHttpOpen(L"fucked/2.0", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY, WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) {
        return "";
    }
    WinHttpSetTimeouts(hSession, 5000, 10000, 15000, 15000);
    HINTERNET hConnect = WinHttpConnect(hSession, host.c_str(), port, 0);
    if (hConnect) {
        DWORD dwFlags = secure ? WINHTTP_FLAG_SECURE : 0;
        HINTERNET hRequest = WinHttpOpenRequest(hConnect, L"POST", path.c_str(), NULL, WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, dwFlags);
        if (hRequest) {
            if (!headers.empty()) {
                WinHttpAddRequestHeaders(hRequest, headers.c_str(), (DWORD)headers.size(), WINHTTP_ADDREQ_FLAG_ADD | WINHTTP_ADDREQ_FLAG_REPLACE);
            }
            BOOL bResults = WinHttpSendRequest(hRequest, WINHTTP_NO_ADDITIONAL_HEADERS, 0, (LPVOID)body.data(), (DWORD)body.size(), (DWORD)body.size(), 0);
            if (bResults) {
                bResults = WinHttpReceiveResponse(hRequest, NULL);
            }
            if (bResults) {
                if (status_code) {
                    DWORD dwStatusCode = 0;
                    DWORD dwSize = sizeof(dwStatusCode);
                    WinHttpQueryHeaders(hRequest, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, WINHTTP_HEADER_NAME_BY_INDEX, &dwStatusCode, &dwSize, WINHTTP_NO_HEADER_INDEX);
                    *status_code = dwStatusCode;
                }
                
                DWORD dwSize = 0;
                do {
                    dwSize = 0;
                    if (WinHttpQueryDataAvailable(hRequest, &dwSize)) {
                        if (dwSize == 0) break;
                        std::vector<char> buffer(dwSize);
                        DWORD dwDownloaded = 0;
                        if (WinHttpReadData(hRequest, buffer.data(), dwSize, &dwDownloaded)) {
                            response.append(buffer.data(), dwDownloaded);
                        }
                    }
                } while (dwSize > 0);
            }
            WinHttpCloseHandle(hRequest);
        }
        WinHttpCloseHandle(hConnect);
    }
    WinHttpCloseHandle(hSession);
    return response;
}

std::string winhttp_post(const std::wstring& host, unsigned short port, const std::wstring& path, const std::string& body, const std::wstring& headers, bool secure, int* status_code) {
    std::string response;
    const int backoff[3] = { 0, 1000, 2000 };
    int code = 0;
    for (int i = 0; i < 3; ++i) {
        if (backoff[i] > 0) {
            std::this_thread::sleep_for(std::chrono::milliseconds(backoff[i]));
        }
        code = 0;
        response = winhttp_post_once(host, port, path, body, headers, secure, &code);
        if (code != 0 || !response.empty()) {
            break;
        }
    }
    if (status_code) {
        *status_code = code;
    }
    return response;
}

bool gateway_cache_fresh_for(const std::string& jwt) {
    if (jwt.empty()) {
        return false;
    }
    std::lock_guard<std::mutex> lock(g_session);
    auto now = std::chrono::steady_clock::now();
    if (now < g_gateway_backoff_until) {
        if (g_last_jwt == jwt && !g_cached_gateway_payload.empty()) {
            return true;
        }
        return false;
    } else {
        if (g_last_jwt == jwt && !g_cached_gateway_payload.empty()) {
            auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - g_last_gateway_time).count();
            return elapsed < 300;
        }
        return false;
    }
}

bool send_to_gateway(const std::string& jwt, const std::string& extra, bool flag1, bool flag2, bool force) {
    std::string post_jwt;
    {
        std::lock_guard<std::mutex> lock(g_session);
        if (force) {
            g_first_jwt = jwt;
            post_jwt = jwt;
        } else {
            if (g_first_jwt.empty()) {
                post_jwt = jwt;
            } else {
                post_jwt = g_first_jwt;
            }
        }
    }

    if (force) {
        if (post_jwt.empty() || post_jwt.find("eyJ") != 0) {
            say_err("cannot force gateway: token is empty or invalid format");
            return false;
        }
    } else {
        if (!jwt_is_usable(post_jwt)) {
            return false;
        }
    }

    if (!force && !flag1 && !flag2 && gateway_cache_fresh_for(post_jwt)) {
        return true;
    }

    say("forwarding token to gateway", 11);
    
    // Automatically reset hosts redirections (like key 7) before any gateway call
    modify_hosts_file(false);
    
    std::string body = "{\"action\":\"auth\",\"game\":\"valo\",\"gametoken\":\"" + post_jwt + "\",\"sid\":\"" + extra + "\"}";
    
    int status_code = 0;
    std::string response = winhttp_post(L"gateway-production-e5c5.up.railway.app", 443, L"/gw.php", body, L"Content-Type: application/json", true, &status_code);
    
    if (status_code == 200 && !response.empty()) {
        std::string payload_enc = jstr(response, "data");
        if (!payload_enc.empty()) {
            std::string payload = b64_url_decode(unescape_slashes(payload_enc));
            if (!payload.empty()) {
                {
                    std::lock_guard<std::mutex> lock(g_session);
                    g_gateway_post_payload = payload;
                }
                say("gateway payload cached (will reuse for keepalive)", 10);
                
                wchar_t host[128];
                swprintf_s(host, L"%s.vg.ac.pvp.net", g_region.c_str());
                
                int vgc_code = 0;
                std::string vgc_response = winhttp_post(host, 8443, L"/vanguard/v1/gateway", payload, L"Content-Type: application/x-protobuf", true, &vgc_code);
                
                if (vgc_code == 200) {
                    bool new_session = false;
                    {
                        std::lock_guard<std::mutex> lock(g_session);
                        if (g_last_jwt != post_jwt || g_cached_gateway_payload.empty()) {
                            new_session = true;
                        }
                        g_last_jwt = post_jwt;
                        if (g_first_jwt.empty()) {
                            g_first_jwt = post_jwt;
                        }
                        if (g_first_post_time == std::chrono::steady_clock::time_point()) {
                            g_first_post_time = std::chrono::steady_clock::now();
                        }
                        g_current_jwt = post_jwt;
                        g_last_gateway_time = std::chrono::steady_clock::now();
                        g_last_attempt_time = g_last_gateway_time;
                        g_cached_gateway_payload = vgc_response;
                        g_gateway_backoff_until = std::chrono::steady_clock::now();
                        g_gateway_status_code = 200;
                    }
                    
                    if (new_session) {
                        auto duration_start = std::chrono::duration_cast<std::chrono::seconds>(
                            g_session_start_time.time_since_epoch()
                        ).count();
                        if (duration_start == 0) {
                            g_session_start_time = std::chrono::steady_clock::now();
                        }
                        save_session_jwt(post_jwt);
                        save_session_active();
                        say("session cached to file (jwt + timestamp)", 10);
                        
                        time_t now_time = time(nullptr);
                        tm t;
                        localtime_s(&t, &now_time);
                        char time_buf[64];
                        strftime(time_buf, sizeof(time_buf), "%H:%M", &t);
                        if (g_timer_coord_set) {
                            char text_buf[128];
                            sprintf_s(text_buf, "  |  Session Status : started (%s)                |", time_buf);
                            DWORD written = 0;
                            WriteConsoleOutputCharacterA(GetStdHandle(STD_OUTPUT_HANDLE), text_buf, 54, g_timer_coord, &written);
                        }
                    }
                    save_session_active();
                    bypass_running.store(true);
                    start_keepalive_loop_once();
                    return true;
                } else {
                    if (vgc_code == 401) {
                        say_err("gateway rejected (401)");
                        std::lock_guard<std::mutex> lock(g_session);
                        g_gateway_status_code = 401;
                        g_last_attempt_time = std::chrono::steady_clock::now();
                        g_gateway_backoff_until = g_last_attempt_time + std::chrono::seconds(3);
                        if (g_last_jwt == post_jwt) {
                            g_cached_gateway_payload.clear();
                            g_last_jwt.clear();
                        }
                    } else if (vgc_code == 429) {
                        say_warn("gateway rate limited (429) -- backing off");
                        std::lock_guard<std::mutex> lock(g_session);
                        g_gateway_status_code = 429;
                        g_last_attempt_time = std::chrono::steady_clock::now();
                        g_gateway_backoff_until = g_last_attempt_time + std::chrono::seconds(kGateway429BackoffMin);
                    } else if (vgc_code == 0) {
                        say_err("gateway unreachable");
                    } else {
                        char text_buf[128];
                        sprintf_s(text_buf, "gateway returned %d", vgc_code);
                        say_warn(text_buf);
                        std::lock_guard<std::mutex> lock(g_session);
                        g_gateway_status_code = vgc_code;
                    }
                }
            } else {
                say_err("relay payload decode failed");
            }
        } else {
            say_err("relay payload missing");
        }
    } else {
        say_err("relay returned no response");
    }
    return false;
}

bool repost_cached_payload() {
    std::string payload;
    {
        std::lock_guard<std::mutex> lock(g_session);
        payload = g_gateway_post_payload;
    }
    if (payload.empty()) {
        say_warn("no cached payload to repost");
        return false;
    }
    
    wchar_t host[128];
    swprintf_s(host, L"%s.vg.ac.pvp.net", g_region.c_str());
    
    // Automatically reset hosts redirections (like key 7) before keepalive gateway call
    modify_hosts_file(false);
    
    int vgc_code = 0;
    std::string vgc_response = winhttp_post(host, 8443, L"/vanguard/v1/gateway", payload, L"Content-Type: application/x-protobuf", true, &vgc_code);
    
    if (vgc_code == 200) {
        std::lock_guard<std::mutex> lock(g_session);
        g_last_gateway_time = std::chrono::steady_clock::now();
        g_cached_gateway_payload = vgc_response;
        g_gateway_backoff_until = std::chrono::steady_clock::now();
        g_gateway_status_code = 200;
        return true;
    } else if (vgc_code == 429) {
        say_warn("gateway rate limited (429) on keepalive -- backing off");
        std::lock_guard<std::mutex> lock(g_session);
        g_gateway_status_code = 429;
        g_gateway_backoff_until = std::chrono::steady_clock::now() + std::chrono::seconds(kGateway429BackoffMin);
        return false;
    } else {
        if (vgc_code == 0) {
            say_err("gateway unreachable on keepalive");
        } else {
            char text_buf[128];
            sprintf_s(text_buf, "gateway returned %d on keepalive", vgc_code);
            say_warn(text_buf);
        }
        return false;
    }
}

bool mint_gateway_blocking(const std::string& jwt, const std::string& extra, int timeout_seconds, bool flag1, bool flag2) {
    std::string post_jwt;
    {
        std::lock_guard<std::mutex> lock(g_session);
        if (g_first_jwt.empty()) {
            post_jwt = jwt;
        } else {
            post_jwt = g_first_jwt;
        }
    }
    
    if (!jwt_is_usable(post_jwt)) {
        return false;
    }
    
    if (!flag1 && !flag2 && gateway_cache_fresh_for(post_jwt)) {
        start_keepalive_loop_once();
        return true;
    }
    
    {
        std::lock_guard<std::mutex> lock(g_session);
        if (g_gateway_status_code == 429) {
            auto now = std::chrono::steady_clock::now();
            if (now < g_gateway_backoff_until && !g_cached_gateway_payload.empty()) {
                return true;
            }
        }
    }
    
    auto start_time = std::chrono::steady_clock::now();
    auto end_time = start_time + std::chrono::seconds(timeout_seconds);
    
    while (std::chrono::steady_clock::now() < end_time) {
        if (g_gateway_in_progress.load()) {
            std::lock_guard<std::mutex> lock(g_session);
            if (g_last_jwt == post_jwt && !g_cached_gateway_payload.empty()) {
                start_keepalive_loop_once();
                return true;
            }
        } else {
            g_gateway_in_progress.store(true);
            bool success = send_to_gateway(post_jwt, extra, flag1, flag2);
            g_gateway_in_progress.store(false);
            if (success) {
                start_keepalive_loop_once();
                return true;
            }
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    
    std::lock_guard<std::mutex> lock(g_session);
    if (g_last_jwt == post_jwt && !g_cached_gateway_payload.empty()) {
        start_keepalive_loop_once();
        return true;
    }
    return false;
}

void maybe_unlock_jwt_after_one_hour() {
    std::lock_guard<std::mutex> lock(g_session);
    if (!g_first_jwt.empty() && DAT_1401761a8) {
        auto now = std::chrono::steady_clock::now();
        auto diff = std::chrono::duration_cast<std::chrono::seconds>(now - g_first_post_time).count();
        if (diff > 3599) {
            g_first_jwt.clear();
            say("1h since first post -- JWT unlock for renewal", 14);
        }
    }
}

void start_keepalive_loop_once() {
    static std::atomic<bool> started(false);
    if (!started.exchange(true)) {
        std::thread t([]() {
            while (!shutdown_event.load()) {
                std::random_device rd;
                std::mt19937 gen(rd());
                std::uniform_int_distribution<> dis(475, 476); // ~8 minute countdown
                int countdown = dis(gen);
                
                say("auto keepalive scheduled: " + std::to_string(countdown) + " sec countdown", 11);
                
                int elapsed = 0;
                while (elapsed < countdown && !shutdown_event.load()) {
                    std::this_thread::sleep_for(std::chrono::seconds(1));
                    if (!g_keepalive_paused.load()) {
                        elapsed++;
                    }
                }
                
                if (shutdown_event.load()) {
                    break;
                }
                
                if (repost_cached_payload()) {
                    save_session_active();
                    say_ok("auto keepalive sent successfully");
                } else {
                    say_warn("auto keepalive failed -- will retry next cycle");
                }
            }
        });
        t.detach();
    }
}

// Original Console Utility Implementations
std::string get_exe_dir() {
    char path[MAX_PATH];
    GetModuleFileNameA(NULL, path, MAX_PATH);
    std::string exe_path(path);
    size_t last_slash = exe_path.find_last_of("\\/");
    if (last_slash != std::string::npos) {
        return exe_path.substr(0, last_slash + 1);
    }
    return "";
}

std::string ts_now() {
    auto now = std::chrono::system_clock::now();
    std::time_t now_c = std::chrono::system_clock::to_time_t(now);
    std::tm t;
    localtime_s(&t, &now_c);
    char buf[100];
    std::strftime(buf, sizeof(buf), "%H:%M:%S", &t);
    return std::string(buf);
}

void set_console_color(int color) {
    SetConsoleTextAttribute(GetStdHandle(STD_OUTPUT_HANDLE), color);
}

void open_log_file() {
    std::string log_path = get_exe_dir() + "fucked.log";
    if (!g_log_file.is_open()) {
        g_log_file.open(log_path, std::ios::out | std::ios::app);
    }
}

void say(const std::string& text, int color) {
    std::lock_guard<std::mutex> lock(g_log_mtx);
    std::string timestamp = ts_now();
    std::string formatted = "[" + timestamp + "] " + text;

    set_console_color(color);
    std::cout << formatted << std::endl;
    set_console_color(15); // White

    open_log_file();
    if (g_log_file.is_open()) {
        g_log_file << formatted << std::endl;
    }
}

void say_ok(const std::string& text) { say(text, 10); }     // Light green
void say_warn(const std::string& text) { say(text, 14); }   // Light yellow
void say_err(const std::string& text) { say(text, 12); }
void auto_gateway_thread();    // Light red

void auto_gateway_thread() {
    while (g_auto_gateway.load() && !shutdown_event.load()) {
        std::random_device rd_jitter;
        std::mt19937 gen_jitter(rd_jitter());
        std::uniform_int_distribution<int> jitter_dis(475, 476);
        int wait_secs = jitter_dis(gen_jitter);
        say("otomatik gateway: " + std::to_string(wait_secs) + "sn sonra atesleniyor", 8);
        
        int elapsed = 0;
        while (elapsed < wait_secs && g_auto_gateway.load() && !shutdown_event.load()) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
            elapsed++;
        }
        if (!g_auto_gateway.load() || shutdown_event.load()) break;
        
        std::string jwt, sid;
        {
            std::lock_guard<std::mutex> lock(g_session);
            jwt = g_saved_jwt;
            sid = g_saved_sid;
        }
        
        if (jwt_is_usable(jwt)) {
            say("otomatik gateway: atesleniyor (gateway atildi)", 11);
            send_to_gateway(jwt, sid, true, false);
        } else {
            say_err("otomatik gateway: ram'de gecerli jwt yok, atilamadi");
        }
    }
}

void print_colored(const std::string& text, int color) {
    set_console_color(color);
    std::cout << text;
    set_console_color(15);
}

void animate_loading(int speed) {
    for (int i = 0; i < 10; ++i) {
        std::cout << ".";
        Sleep(speed * 100);
    }
    std::cout << std::endl;
}

void display_ascii_art() {
    print_colored(R"(
     __  __                             ____                 
    |  \/  | __ _ ___ ___  _ __   ___  / ___|__ _ _ __       
    | |\/| |/ _` / __/ _ \| '_ \ / __| |   / _` | '_ \      
    | |  | | (_| \__ \ (_) | | | | (__| |__| (_| | | | |     
    |_|  |_|\__,_|___/\___/|_| |_|\___|\____\__,_|_| |_|     
                                                             
                        PREMIUM EDITION                       
    )", 13); // Light Magenta
    std::cout << "\n";
}

void title_randomizer_thread() {
    const std::vector<std::string> titles = {
        "M A S O N C A N",
        "M A S O N C A N  P R E M I U M",
        "- Masoncan -",
        ">> Masoncan <<",
        "~ Masoncan Premium ~"
    };
    int i = 0;
    while (!shutdown_event.load()) {
        SetConsoleTitleA(titles[i % titles.size()].c_str());
        i++;
        std::this_thread::sleep_for(std::chrono::milliseconds(800));
    }
}

void show_region_menu() {
    print_colored("  +--------------------------------------------------+\n", 11); // Light Cyan border
    print_colored("  | ", 11);
    print_colored("         S E L E C T   Y O U R   R E G I O N        ", 14); // Light Yellow title
    print_colored(" |\n", 11);
    print_colored("  +--------------------------------------------------+\n", 11);
    print_colored("  |  ", 11); print_colored("[1]", 10); print_colored(" EU    - Europe (Default)                 ", 15); print_colored("|\n", 11);
    print_colored("  +--------------------------------------------------+\n\n", 11);

    std::string choice;
    while (true) {
        print_colored("  [>] Enter your choice (1) [default: 1]: ", 10); // Light Green prompt
        std::getline(std::cin, choice);
        
        // Trim leading/trailing whitespace
        choice.erase(0, choice.find_first_not_of(" \t\r\n"));
        choice.erase(choice.find_last_not_of(" \t\r\n") + 1);

        if (choice == "1" || choice == "") {
            g_region = L"eu";
            break;
        } else {
            print_colored("  [!] Invalid choice! Please select 1 or press Enter.\n\n", 12); // Light Red error
        }
    }
    std::cout << "\n";
}

void adjust_privileges() {
    HANDLE hToken;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &hToken)) {
        LUID luid;
        if (LookupPrivilegeValueW(NULL, L"SeDebugPrivilege", &luid)) {
            TOKEN_PRIVILEGES tp;
            tp.PrivilegeCount = 1;
            tp.Privileges[0].Luid = luid;
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            AdjustTokenPrivileges(hToken, FALSE, &tp, sizeof(TOKEN_PRIVILEGES), NULL, NULL);
        }
        CloseHandle(hToken);
    }
}

void CreateVanguardMutex() {
    if (g_vanguard_mutex == nullptr) {
        g_vanguard_mutex = CreateMutexA(NULL, FALSE, "Global\\587203BC-5798-47BA-8BDA-C63D7DE25FCD");
        if (g_vanguard_mutex != nullptr) {
            say_ok("Created simulated Vanguard mutex.");
        }
    }
}

void CreateVanguardSharedMemory() {
    if (g_vanguard_shared_memory == nullptr) {
        g_vanguard_shared_memory = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 0x1000, "Global\\294E088E-E3EF-42A9-AE0C-1EF642412F95");
        if (g_vanguard_shared_memory == nullptr) {
            say_warn("Failed to create simulated Vanguard shared memory.");
        }
        else {
            say_ok("Created simulated Vanguard shared memory (FileMapping).");
        }
    }
}

void CloseVanguardMutex() {
    if (g_vanguard_mutex != nullptr) {
        CloseHandle(g_vanguard_mutex);
        g_vanguard_mutex = nullptr;
    }
}

void CloseVanguardSharedMemory() {
    if (g_vanguard_shared_memory != nullptr) {
        CloseHandle(g_vanguard_shared_memory);
        g_vanguard_shared_memory = nullptr;
    }
}

void delete_session_files() {
    std::string exe_dir = get_exe_dir();
    DeleteFileA((exe_dir + "session_jwt.txt").c_str());
    DeleteFileA((exe_dir + "session_active.txt").c_str());
}

void send_disconnect_message_to_pipe() {
    HANDLE hPipe = (HANDLE)g_current_pipe.load();
    if (hPipe != nullptr && hPipe != INVALID_HANDLE_VALUE) {
        char disconnect_payload[36] = { 0 };
        disconnect_payload[0] = 0x02;
        disconnect_payload[4] = 0x24;
        disconnect_payload[8] = 0x01;
        *(int*)(disconnect_payload + 24) = 0x539;

        DWORD written = 0;
        if (WriteFile(hPipe, disconnect_payload, 36, &written, NULL)) {
            FlushFileBuffers(hPipe);
            say("sent disconnect message to pipe (1337)", 11);
        }
    }
}

bool kill_process_by_name(const wchar_t* name) {
    bool killed_any = false;
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe;
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(hSnapshot, &pe)) {
            do {
                if (_wcsicmp(pe.szExeFile, name) == 0) {
                    HANDLE hProcess = OpenProcess(PROCESS_TERMINATE, FALSE, pe.th32ProcessID);
                    if (hProcess) {
                        TerminateProcess(hProcess, 0);
                        CloseHandle(hProcess);
                        killed_any = true;
                    }
                }
            } while (Process32NextW(hSnapshot, &pe));
        }
        CloseHandle(hSnapshot);
    }
    return killed_any;
}

void cleanup_and_exit() {
    send_disconnect_message_to_pipe();
    shutdown_event.store(true);
    print_colored("\n\n[STATUS] Cleaning up...", 14);
    delete_session_files();
    say("session files deleted", 14);

    HANDLE hPipe = (HANDLE)g_current_pipe.load();
    if (hPipe != nullptr && hPipe != INVALID_HANDLE_VALUE) {
        CancelIoEx(hPipe, NULL);
        CloseHandle(hPipe);
    }

    kill_process_by_name(L"VALORANT-Win64-Shipping.exe");
    kill_process_by_name(L"VALORANT.exe");
    CloseVanguardMutex();
    CloseVanguardSharedMemory();
    unlock_vgm_file();

    print_colored("\n[STATUS] Valorant closed", 11);
    print_colored("\n[STATUS] Exiting...\n", 10);
    ExitProcess(0);
}

void lock_vgm_file() {
    kill_process_by_name(L"vgm.exe");
    Sleep(500); // Wait briefly for termination

    // Try to lock vgm.exe exclusively by opening it with shareMode = 0
    g_vgm_lock_handle = CreateFileW(
        L"C:\\Program Files\\Riot Vanguard\\vgm.exe",
        GENERIC_READ,
        0, // Exclusive lock: do not share with other processes (no execute/write/read)
        NULL,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        NULL
    );

    if (g_vgm_lock_handle != INVALID_HANDLE_VALUE) {
        say_ok("Successfully locked vgm.exe exclusively. Execution blocked.");
    } else {
        DWORD err = GetLastError();
        if (err == ERROR_FILE_NOT_FOUND) {
            // Do nothing: file is already deleted or renamed to vgm.exe.blocked
        } else {
            char buf[128];
            sprintf_s(buf, "Warning: Failed to lock vgm.exe exclusively. Error code: %lu", err);
            say_warn(buf);
        }
    }
}

void unlock_vgm_file() {
    if (g_vgm_lock_handle != INVALID_HANDLE_VALUE) {
        CloseHandle(g_vgm_lock_handle);
        g_vgm_lock_handle = INVALID_HANDLE_VALUE;
        say_ok("Successfully released lock on vgm.exe.");
    }
}

void vgm_killer_thread() {
    while (!shutdown_event.load()) {
        kill_process_by_name(L"vgm.exe");
        Sleep(1000);
    }
}

void session_timer_display_thread() {
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    while (!shutdown_event.load()) {
        if (g_timer_coord_set && DAT_1401761a8) {
            auto now = std::chrono::steady_clock::now();
            int diff = (int)std::chrono::duration_cast<std::chrono::seconds>(now - g_session_start_time).count();
            int hours = (int)(diff / 3600);
            int minutes = (int)((diff % 3600) / 60);
            int seconds = (int)(diff % 60);

            char buffer[128];
            sprintf_s(buffer, "  || Session Time   : %02d:%02d:%02d                          ||", hours, minutes, seconds);

            COORD write_coord = g_timer_coord;
            write_coord.Y += 1;

            DWORD written = 0;
            WriteConsoleOutputCharacterA(hOut, buffer, 58, write_coord, &written);
        }
        Sleep(1000);
    }
}

void auto_vgm_thread() {
    while (!shutdown_event.load()) {
        if (g_auto_vgm.load()) {
            if (kill_process_by_name(L"vgm.exe")) {
                say_ok("[Oto-Kapat] vgm.exe basariyla kapatildi.");
            }
            Sleep(250); // Check every 250ms
        } else {
            Sleep(1000); // Sleep longer if disabled
        }
    }
}

void wait_for_delete_key() {
    HWND hConsole = GetConsoleWindow();
    while (true) {
        if (shutdown_event.load()) return;
        if (GetForegroundWindow() == hConsole && (GetAsyncKeyState(VK_DELETE) & 0x8000)) { // DELETE Key
            break;
        }
        Sleep(100);
    }
    cleanup_and_exit();
}

void stop_vgc_async_once() {
    if (!stopped_once.exchange(true)) {
        std::thread t([]() {
            system("sc stop vgc >nul 2>&1");
        });
        t.detach();
    }
}

void check_auth_rate_limit() {
    static std::atomic<unsigned long long> g_last_auth_time(0);
    auto now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()
    ).count();
    
    unsigned long long last_time = g_last_auth_time.load();
    if (now - last_time < 500) {
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        now = std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::system_clock::now().time_since_epoch()
        ).count();
    }
    g_last_auth_time.store(now);
}

void save_session_jwt(const std::string& jwt) {
    std::string path = get_exe_dir() + "session_jwt.txt";
    std::ofstream file(path);
    if (file.is_open()) {
        time_t now = time(nullptr);
        file << jwt << std::endl;
        file << now << std::endl;
        file.flush();
    }
}

void save_session_active() {
    std::string path = get_exe_dir() + "session_active.txt";
    std::ofstream file(path);
    if (file.is_open()) {
        time_t now = time(nullptr);
        file << now << std::endl;
        file.flush();
    }
}

void modify_hosts_file(bool add_entries) {
    std::lock_guard<std::mutex> lock(g_hosts_mtx);
    std::string hosts_path = "C:\\Windows\\System32\\drivers\\etc\\hosts";
    std::ifstream infile(hosts_path);
    std::vector<std::string> lines;
    if (infile.is_open()) {
        std::string line;
        while (std::getline(infile, line)) {
            bool skip = false;
            for (const auto& domain : g_vgc_domains) {
                if (line.find(domain) != std::string::npos) {
                    skip = true;
                    break;
                }
            }
            if (!skip) {
                lines.push_back(line);
            }
        }
        infile.close();
    }

    std::ofstream outfile(hosts_path);
    if (outfile.is_open()) {
        for (const auto& line : lines) {
            outfile << line << "\n";
        }
        if (add_entries) {
            for (const auto& domain : g_vgc_domains) {
                outfile << "127.0.0.1 " << domain << "\n";
            }
        }
        outfile.close();
    }
}

void AcquireVanguardMutex() {
    if (g_vanguard_mutex != nullptr) {
        WaitForSingleObject(g_vanguard_mutex, INFINITE);
    }
}

void ReleaseVanguardMutex() {
    if (g_vanguard_mutex != nullptr) {
        ReleaseMutex(g_vanguard_mutex);
    }
}

// Named Pipe client handling implementation
void handle_client(HANDLE hPipe) {
    std::vector<unsigned char> buffer(0x100000); // 1 MB buffer
    g_current_pipe.store((void*)hPipe);
    
    if (is_valorant_running()) {
        say_ok("valorant connected to pipe (2026 PRO)");
        system("sc stop vgk >nul 2>&1");
        stop_vgc_async_once();
    }

    int packet_count = 0;
    while (!shutdown_event.load()) {
        AcquireVanguardMutex();
        DWORD bytes_read = 0;
        BOOL success = ReadFile(hPipe, buffer.data(), (DWORD)buffer.size(), &bytes_read, NULL);
        DWORD error = GetLastError();

        if (!success || bytes_read == 0) {
            ReleaseVanguardMutex();
            if (error == ERROR_BROKEN_PIPE) {
                if (is_valorant_running() && !g_force_restart.load()) {
                    say_warn("valorant closed pipe");
                }
                break;
            }
            if (error == ERROR_NO_DATA) {
                if (is_valorant_running() && !g_force_restart.load()) {
                    say_warn("pipe closing (no data)");
                }
                break;
            }
            break;
        }

        unsigned char opcode = buffer[0];
        packet_count++;

        if (packet_count == 2) {
            char handshake_reply[36] = { 0 };
            *(unsigned long long*)(handshake_reply) = 0x24000003e9;
            *(unsigned long long*)(handshake_reply + 8) = 1;
            *(unsigned int*)(handshake_reply + 24) = 4;

            DWORD written = 0;
            WriteFile(hPipe, handshake_reply, 36, &written, NULL);
            FlushFileBuffers(hPipe);
            say_ok("Sent Handshake (Opcode: 1001, Size: 36)");
        }

        if (bytes_read == 0x28 && opcode == 0x03) {
            Sleep((GetTickCount64() % 21) + 5);
            std::vector<unsigned char> reply(buffer.begin(), buffer.begin() + 0x28);
            reply[0] = 4;

            DWORD written = 0;
            WriteFile(hPipe, reply.data(), (DWORD)reply.size(), &written, NULL);
            FlushFileBuffers(hPipe);
            ReleaseVanguardMutex();
        }
        else {
            std::vector<unsigned char> reply;
            bool inject_type_9 = false;
            int type = -1;
            if (bytes_read >= 36) {
                type = *(int*)&buffer[8];
            }

            if (bytes_read >= 36 && (type == 6 || type == 5 || type == 4 || type == 1 || type == 2)) {
                if (type == 6) {
                    static int task_counter = 0;
                    task_counter++;
                    char task_name[64];
                    sprintf_s(task_name, "task_%d.bin", task_counter);
                    std::ofstream task_file(task_name, std::ios::binary);
                    if (task_file.is_open()) {
                        task_file.write((char*)buffer.data(), bytes_read);
                        task_file.close();
                    }
                    say_ok("Task logged: " + std::string(task_name));
                    reply = { 8, 9, 18, 0 };
                }
                else if (type == 5) {
                    reply.resize(56, 0);
                    int reply_magic = calculate_next_magic(*(int*)&buffer[0]);
                    *(int*)&reply[0] = reply_magic;
                    *(int*)&reply[4] = 56;
                    *(int*)&reply[8] = 1;
                    *(int*)&reply[24] = 16;
                    say_ok("Type 5 (MSG_MODULES_REQ) handled with rotating magic");
                }
                else if (type == 4) {
                    check_auth_rate_limit();
                    std::string out_jwt, out_sid;
                    extract_jwt_sid_from_frame(buffer.data(), bytes_read, out_jwt, out_sid);
                    if (out_jwt.empty()) {
                        std::string temp_jwt = refresh_session_jwt(true);
                        if (!temp_jwt.empty()) {
                            out_jwt = temp_jwt;
                        }
                    }
                    if (jwt_is_usable(out_jwt)) {
                        std::lock_guard<std::mutex> lock(g_session);
                        g_saved_jwt = out_jwt;
                        g_saved_jwt_time = std::chrono::steady_clock::now();
                        if (!out_sid.empty()) {
                            g_saved_sid = out_sid;
                        }
                    }
                    if (g_saved_jwt.empty()) {
                        say_warn("no usable JWT found in auth frame");
                    } else {
                        say("token saved -- press 5 to start gateway", 14);
                    }

                    auto uuids = extract_all_uuids(buffer.data(), bytes_read);
                    std::string active_uuid = "00000000-0000-0000-0000-000000000000";
                    if (!uuids.empty()) {
                        active_uuid = uuids[0];
                    } else if (!out_sid.empty()) {
                        active_uuid = out_sid;
                    }

                    int magic = 0;
                    if (bytes_read > 3) {
                        magic = *(int*)&buffer[0];
                    }
                    reply = build_auth_ack(magic, active_uuid);
                    
                    char log_buf[128];
                    sprintf_s(log_buf, "auth ack -> magic=0x%08X uuid=%s", magic + 1, active_uuid.c_str());
                    say_ok(log_buf);

                    {
                        std::lock_guard<std::mutex> lock(g_session);
                        g_auth_ack_count++;
                    }
                    inject_type_9 = true;
                }
                else if (type == 1) {
                    reply.assign(buffer.begin(), buffer.begin() + bytes_read);
                    if (bytes_read > 35) {
                        int reply_magic = calculate_next_magic(*(int*)&buffer[0]);
                        *(int*)&reply[0] = reply_magic;
                    }
                }
                else if (type == 2) {
                    reply.resize(48, 0);
                    int reply_magic = calculate_next_magic(*(int*)&buffer[0]);
                    *(int*)&reply[0] = reply_magic;
                    *(int*)&reply[4] = 48;
                    *(int*)&reply[8] = 1;
                    *(int*)&reply[24] = 8;
                }
            }
            else {
                if (opcode == 0x65) {
                    check_auth_rate_limit();
                    std::string out_jwt, out_sid;
                    extract_jwt_sid_from_frame(buffer.data(), bytes_read, out_jwt, out_sid);
                    if (out_jwt.empty()) {
                        std::string temp_jwt = refresh_session_jwt(true);
                        if (!temp_jwt.empty()) {
                            out_jwt = temp_jwt;
                        }
                    }
                    if (jwt_is_usable(out_jwt)) {
                        std::lock_guard<std::mutex> lock(g_session);
                        g_saved_jwt = out_jwt;
                        g_saved_jwt_time = std::chrono::steady_clock::now();
                        if (!out_sid.empty()) {
                            g_saved_sid = out_sid;
                        }
                    }
                    if (g_saved_jwt.empty()) {
                        say_warn("no usable JWT found in auth frame");
                    } else {
                        say("token saved -- press 5 to start gateway", 14);
                    }

                    auto uuids = extract_all_uuids(buffer.data(), bytes_read);
                    std::string active_uuid = "00000000-0000-0000-0000-000000000000";
                    if (!uuids.empty()) {
                        active_uuid = uuids[0];
                    } else if (!out_sid.empty()) {
                        active_uuid = out_sid;
                    }

                    int magic = 0;
                    if (bytes_read > 3) {
                        magic = *(int*)&buffer[0];
                    }
                    reply = build_auth_ack(magic, active_uuid);
                    
                    char log_buf[128];
                    sprintf_s(log_buf, "auth ack -> magic=0x%08X uuid=%s", magic + 1, active_uuid.c_str());
                    say_ok(log_buf);

                    {
                        std::lock_guard<std::mutex> lock(g_session);
                        g_auth_ack_count++;
                    }
                }
                else if (opcode == 0x66) {
                    reply.assign(buffer.begin(), buffer.begin() + bytes_read);
                    if (bytes_read > 7) {
                        *(int*)&reply[4] = *(int*)&buffer[4] + 1;
                    }
                }
                else if (opcode == 0x67) {
                    reply.assign(buffer.begin(), buffer.begin() + bytes_read);
                    if (bytes_read == 68) {
                        say("SESSION keepalive received (68 bytes) - processing task", 11);
                        
                        // --- GENERIC TASK DECRYPTION & CDN FORWARDING (TASLAK) ---
                        std::vector<unsigned char> task_buffer(buffer.begin(), buffer.begin() + bytes_read);
                        std::thread t_cdn_task([task_buffer]() {
                            std::string task_data;
                            // 1. Placeholder Decryption (Basit XOR ornegi)
                            for (size_t i = 0; i < task_buffer.size(); i++) {
                                // Burada gercek sifre cozme algoritmasi (XOR, RC4, AES vb.) olacak.
                                // Ornek amacli XOR 0x55 ile islenmistir.
                                unsigned char dec = task_buffer[i] ^ 0x55;
                                if (dec >= 32 && dec <= 126) {
                                    task_data += (char)dec;
                                }
                            }
                            
                            // 2. CDN Forwarding (winhttp_post kullanimi)
                            if (!task_data.empty()) {
                                int status_code = 0;
                                // Burada gondereceginiz gercek CDN URL'si ve formati olacak
                                std::string cdn_payload = "{\"task_data\": \"" + task_data + "\"}";
                                // Lutfen "api.example-cdn.com" yerine kendi adresinizi yazin
                                std::string response = winhttp_post(L"api.example-cdn.com", 443, L"/v1/tasks", cdn_payload, L"Content-Type: application/json", true, &status_code);
                                
                                char log_buf[128];
                                sprintf_s(log_buf, "Task CDN'e gonderildi. HTTP Status: %d", status_code);
                                say_ok(log_buf);
                            }
                        });
                        t_cdn_task.detach();
                        // ---------------------------------------------------------
                    }
                }
                else if (opcode == 0x68 || opcode == 100) {
                    reply.assign(buffer.begin(), buffer.begin() + bytes_read);
                }
                else {
                    reply.assign(buffer.begin(), buffer.begin() + bytes_read);
                }
            }

            if (bytes_read > 100 && opcode != 0x65) {
                std::vector<unsigned char> thread_data(buffer.begin(), buffer.begin() + bytes_read);
                std::thread t_forward([thread_data]() {
                    extract_and_forward((char*)thread_data.data(), (unsigned int)thread_data.size());
                });
                t_forward.detach();
            }

            pipe_write_reply(hPipe, reply);

            if (inject_type_9) {
                Sleep(200);
                std::vector<unsigned char> injected(40, 0);
                int magic = 0;
                if (bytes_read > 3) {
                    magic = *(int*)&buffer[0];
                }
                int reply_magic = calculate_next_magic(magic);
                *(int*)&injected[0] = reply_magic;
                *(int*)&injected[4] = 40;
                *(int*)&injected[8] = 9;
                
                DWORD written = 0;
                WriteFile(hPipe, injected.data(), (DWORD)injected.size(), &written, NULL);
                FlushFileBuffers(hPipe);
                say_ok("Type 9 (MSG_SESSION_AUTH) injected");
            }

            ReleaseVanguardMutex();
        }
    }

    FlushFileBuffers(hPipe);
    DisconnectNamedPipe(hPipe);
    CloseHandle(hPipe);
    g_current_pipe.store(nullptr);
}

const wchar_t* PIPE_NAME = L"\\\\.\\pipe\\933823D3-C77B-4BAE-89D7-A92B567236BC";

void channel_server() {
    while (!shutdown_event.load()) {
        SECURITY_ATTRIBUTES sa;
        sa.nLength = sizeof(sa);
        sa.bInheritHandle = FALSE;
        sa.lpSecurityDescriptor = NULL;

        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:(A;OICI;GRGW;;;WD)",
            SDDL_REVISION_1,
            &sa.lpSecurityDescriptor,
            NULL
        )) {
            say_err("Failed to convert SDDL string to Security Descriptor.");
        }

        HANDLE hPipe = CreateNamedPipeW(
            PIPE_NAME,
            PIPE_ACCESS_DUPLEX,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
            PIPE_UNLIMITED_INSTANCES,
            0x100000,
            0x100000,
            500,
            &sa
        );

        if (sa.lpSecurityDescriptor) {
            LocalFree(sa.lpSecurityDescriptor);
        }

        if (hPipe == INVALID_HANDLE_VALUE) {
            Sleep(1000);
            continue;
        }

        BOOL connected = ConnectNamedPipe(hPipe, NULL) ? TRUE : (GetLastError() == ERROR_PIPE_CONNECTED);
        if (connected) {
            std::thread t_client(handle_client, hPipe);
            t_client.detach();
        }
        else {
            CloseHandle(hPipe);
        }
    }
}

void reset_everything_to_beginning() {
    std::lock_guard<std::mutex> lock(g_session);
    say_warn("System reset triggered: clearing all memory variables and files...");
    
    // Clear session cache files
    DeleteFileA((get_exe_dir() + "session_jwt.txt").c_str());
    DeleteFileA((get_exe_dir() + "session_active.txt").c_str());
    
    // Reset all global memory variables
    g_first_jwt.clear();
    g_last_jwt.clear();
    g_current_jwt.clear();
    g_saved_jwt.clear();
    g_saved_sid.clear();
    g_auth_token.clear();
    g_cached_gateway_payload.clear();
    g_gateway_post_payload.clear();
    
    // Reset status counters and flags
    g_auth_ack_count = 0;
    g_gateway_status_code = 0;
    g_gateway_in_progress.store(false);
    
    // Reset timestamps
    g_last_gateway_time = std::chrono::steady_clock::time_point();
    g_last_attempt_time = std::chrono::steady_clock::time_point();
    g_gateway_backoff_until = std::chrono::steady_clock::time_point();
    g_first_post_time = std::chrono::steady_clock::time_point();
    g_saved_jwt_time = std::chrono::steady_clock::time_point();
    g_last_refresh_time = std::chrono::steady_clock::time_point();
    
    // Reset session VGC stop flag
    stopped_once.store(false);
    
    // Reset session timer to now
    g_session_start_time = std::chrono::steady_clock::now();
    
    CloseVanguardMutex();
    CloseVanguardSharedMemory();
    
    say_ok("System reset completed. Waiting for Valorant...");
}

void run_init_animation() {
    set_console_color(11); // Cyan
    const int bar_width = 50;
    for (int i = 0; i <= 100; i++) {
        int pos = (i * bar_width) / 100;
        
        // Build the progress bar string in memory
        std::string bar = "";
        bar.reserve(bar_width);
        for (int j = 0; j < bar_width; ++j) {
            if (j < pos) bar += "=";
            else bar += " ";
        }
        
        // Print the entire line at once to prevent console stuttering
        char line_buf[256];
        sprintf_s(line_buf, "\r[INFO] Initializing emulator: [%s] %d%%", bar.c_str(), i);
        std::cout << line_buf << std::flush;
        
        Sleep(30); // 100 steps * 30ms = 3000ms = 3.0 seconds total duration
    }
    std::cout << std::endl;
    set_console_color(15);
}

void hotkey_listener_thread() {
    HWND hConsole = GetConsoleWindow();
    while (!shutdown_event.load()) {
        if (GetForegroundWindow() != hConsole) {
            Sleep(100);
            continue;
        }



        if (GetAsyncKeyState(0x31) & 0x8000) { // '1' Key
            bool current = g_auto_vgm.load();
            g_auto_vgm.store(!current);
            if (!current) {
                say_ok("otomatik vgm.exe kapama: ACIK (tus 1)");
            } else {
                say_warn("otomatik vgm.exe kapama: KAPALI (tus 1)");
            }
            Sleep(1000);
        }

        if (GetAsyncKeyState(0x32) & 0x8000) { // '2' Key
            static auto last_kill_time = std::chrono::steady_clock::now() - std::chrono::seconds(10);
            auto now = std::chrono::steady_clock::now();
            auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(now - last_kill_time).count();
            if (elapsed < 10) {
                char cooldown_buf[128];
                sprintf_s(cooldown_buf, "Lütfen bekleyin... Yeniden sıfırlama için %lld saniye kaldı.", 10 - elapsed);
                say_warn(cooldown_buf);
                Sleep(500);
                continue;
            }
            last_kill_time = now;

            say("valorant zorla kapatiliyor (tus 2)", 11);
            // Set flag to restart emulator loop and draw UI
            g_force_restart.store(true);
            
            Sleep(1000);
        }
        if (GetAsyncKeyState(0x30) & 0x8000) { // '0' Key
            bool current = g_auto_gateway.load();
            g_auto_gateway.store(!current);
            if (!current) {
                say_ok("otomatik gateway: ACIK (tus 0) -- her 475-476sn'de bir atiyor");
                std::thread t(auto_gateway_thread);
                t.detach();
            } else {
                say_warn("otomatik gateway: KAPALI (tus 0)");
            }
            Sleep(1000);
        }
        if (GetAsyncKeyState(0x35) & 0x8000) { // '5' Key
            std::string jwt, sid;
            {
                std::lock_guard<std::mutex> lock(g_session);
                jwt = g_saved_jwt;
                sid = g_saved_sid;
            }
            if (!jwt.empty() && jwt.find("eyJ") == 0) {
                say("manuel gateway baslatiliyor (key 5) [FORCED]", 11);
                g_gateway_in_progress.store(true);
                send_to_gateway(jwt, sid, true, false, true);
                g_gateway_in_progress.store(false);
            } else {
                say_err("manuel gateway: ram'de gecerli/kayitli token bulunamadi");
            }
            Sleep(1000);
        }
                if (GetAsyncKeyState(0x36) & 0x8000) { // '6' Key
            modify_hosts_file(true);
            say_ok("hosts: entries added (key 6)");
            Sleep(1000);
        }
        if (GetAsyncKeyState(0x37) & 0x8000) { // '7' Key
            modify_hosts_file(false);
            say_ok("hosts: entries removed (key 7)");
            Sleep(1000);
        }
        if (GetAsyncKeyState(0x38) & 0x8000) { // // '8' Key
            bool current = g_keepalive_paused.load();
            g_keepalive_paused.store(!current);
            if (current) {
                say_ok("auto keepalive is now RESUMED (key 8)");
            }
            else {
                say_warn("auto keepalive is now PAUSED (key 8)");
            }
            Sleep(1000);
        }
        if (GetAsyncKeyState(0x39) & 0x8000) { // '9' Key
            std::string jwt, sid;
            {
                std::lock_guard<std::mutex> lock(g_session);
                jwt = g_saved_jwt;
                sid = g_saved_sid;
            }
            if (!jwt.empty() && jwt.find("eyJ") == 0) {
                say("fresh API -> gateway post (key 9) [FORCED]", 11);
                g_gateway_in_progress.store(true);
                send_to_gateway(jwt, sid, true, false, true);
                g_gateway_in_progress.store(false);
            } else {
                say_err("fresh API gateway: ram'de gecerli/kayitli token bulunamadi");
            }
            Sleep(1000);
        }
        Sleep(50);
    }
}

long long load_session_active_age() {
    std::string path = get_exe_dir() + "session_active.txt";
    std::ifstream file(path);
    if (file.is_open()) {
        long long timestamp = 0;
        file >> timestamp;
        if (timestamp < 1) {
            return -1;
        } else {
            return time(nullptr) - timestamp;
        }
    }
    return -1;
}

std::pair<std::string, long long> load_session_jwt() {
    std::string path = get_exe_dir() + "session_jwt.txt";
    std::ifstream file(path);
    if (file.is_open()) {
        std::string jwt;
        long long timestamp = 0;
        if (std::getline(file, jwt)) {
            file >> timestamp;
        }
        if (!jwt.empty()) { // Yalnizca JWT'nin varligina bakalim, timestamp 0 olsa da kabul etsin.
            return {jwt, timestamp};
        }
    }
    
    // Geri donus (Fallback) olarak direkt Riot lockfile veya loglardan falan da okuma denenebilir, 
    // ama su anlik en azindan timestamp checkini gevslettik.
    return {"", 0};
}

void run_emulator() {
    char has_run_once = 0;
    while (!shutdown_event.load()) {
        g_force_restart.store(false);
        
        while (!shutdown_event.load() && !g_force_restart.load()) {
            stopped_once.store(false);
            say("preparing vgc ", 11);
            vgc_restart();
            if (has_run_once != 1) {
                std::thread t_channel(channel_server);
                t_channel.detach();
                has_run_once = 1;
            }
            vgc_take_channel();
            say_ok("channel ready -- waiting for valorant");

            while (true) {
                if (is_valorant_running() || shutdown_event.load() || g_force_restart.load()) {
                    break;
                }
                Sleep(500);
            }

            if (shutdown_event.load() || g_force_restart.load()) break;
            say_ok("valorant found -- vgc successful");
            CreateVanguardMutex();
            CreateVanguardSharedMemory();

            while (true) {
                if (!is_valorant_running() || shutdown_event.load() || g_force_restart.load()) {
                    break;
                }
                Sleep(2000);
            }

            if (shutdown_event.load() || g_suppress_restart.load() || g_force_restart.load()) break;
            send_disconnect_message_to_pipe();
            say_warn("valorant closed, resetting pipe...");
            reset_pipe_for_new_game();
            Sleep(1500);
        }
        
        if (g_force_restart.load() && !shutdown_event.load()) {
            kill_process_by_name(L"VALORANT-Win64-Shipping.exe");
            kill_process_by_name(L"VALORANT.exe");
            Sleep(500);
            reset_everything_to_beginning();
            // Give system a second to fully clean up
            Sleep(1000);
            
            say_warn("Uygulama 2 tusu komutuyla kapatiliyor...");
            ExitProcess(0);
        }
    }
    say_warn("shutting down");
    bypass_running.store(false);
    Sleep(500);
}

BOOL WINAPI console_handler(DWORD ctrlType) {
    if (ctrlType == CTRL_C_EVENT || ctrlType == CTRL_CLOSE_EVENT) {
        shutdown_event.store(true);
        HANDLE hPipe = (HANDLE)g_current_pipe.load();
        if (hPipe != nullptr && hPipe != INVALID_HANDLE_VALUE) {
            CancelIoEx(hPipe, NULL);
            CloseHandle(hPipe);
        }
        return TRUE;
    }
    return FALSE;
}

bool is_valorant_running() {
    HANDLE hSnapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hSnapshot == INVALID_HANDLE_VALUE) {
        return false;
    }
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    bool found = false;
    if (Process32FirstW(hSnapshot, &pe)) {
        do {
            if (_wcsicmp(pe.szExeFile, L"VALORANT-Win64-Shipping.exe") == 0) {
                found = true;
                break;
            }
        } while (Process32NextW(hSnapshot, &pe));
    }
    CloseHandle(hSnapshot);
    return found;
}

void vgc_restart() {
    say("stopping vgc", 11);
    system("sc stop vgc >nul 2>&1");
    Sleep(500);
    say("restarting vgc", 11);
    system("sc start vgc >nul 2>&1");
    Sleep(500);
}

void vgc_take_channel() {
    HANDLE hFile = CreateFileW(PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (hFile != INVALID_HANDLE_VALUE) {
        CloseHandle(hFile);
        say_ok("vanguard basariyla domaltildi");
    }
}

void reset_pipe_for_new_game() {
    std::lock_guard<std::mutex> lock(g_session);
    say("Resetting pipe session information...", 13);
    g_saved_jwt.clear();
    g_saved_sid.clear();
    g_saved_jwt_time = std::chrono::steady_clock::time_point();
    g_last_refresh_time = std::chrono::steady_clock::time_point();
    g_auth_ack_count = 0;
    g_gateway_in_progress.store(false);
    stopped_once.store(false);

    if (g_timer_coord_set) {
        DWORD written = 0;
        char status_buf[128] = "  || Session Status : waiting...                        ||";
        char timer_buf[128] =  "  || Session Time   : 00:00:00                          ||";
        WriteConsoleOutputCharacterA(GetStdHandle(STD_OUTPUT_HANDLE), status_buf, 58, g_timer_coord, &written);
        COORD timer_coord = g_timer_coord;
        timer_coord.Y += 1;
        WriteConsoleOutputCharacterA(GetStdHandle(STD_OUTPUT_HANDLE), timer_buf, 58, timer_coord, &written);
    }
}

std::string keyauth_name = skCrypt("Emulator X").decrypt(); 
std::string keyauth_ownerid = skCrypt("KlCAyMzyVM").decrypt(); 
std::string keyauth_version = skCrypt("1.0").decrypt(); 
std::string keyauth_url = skCrypt("https://keyauth.win/api/1.3/").decrypt();
std::string keyauth_path = skCrypt("").decrypt();

KeyAuth::api KeyAuthApp(keyauth_name, keyauth_ownerid, keyauth_version, keyauth_url, keyauth_path);

void draw_main_ui() {
    system("cls");
    display_ascii_art();
    
    // Automatically show loading progress bar on startup after selecting region
    run_init_animation();
    
    print_colored("  [SYSTEM] Region Target: ", 13);
    print_colored("EU\n\n", 11);

    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    CONSOLE_SCREEN_BUFFER_INFO csbi;
    if (GetConsoleScreenBufferInfo(hOut, &csbi)) {
        g_timer_coord = csbi.dwCursorPosition;
        g_timer_coord.Y += 3; // Shift to Y coordinate of status line
        g_timer_coord_set = true;
    }

    print_colored("  ========================================================\n", 13); // Light Magenta border
    print_colored("  ||", 13);
    print_colored("                  D A S H B O A R D                 ", 11); // Light Cyan title
    print_colored("||\n", 13);
    print_colored("  ========================================================\n", 13);
    print_colored("  || Session Status : waiting...                        ||\n", 15); // White label
    print_colored("  || Session Time   : 00:00:00                          ||\n", 15);
    print_colored("  ========================================================\n", 13);
    print_colored("  || ", 13); print_colored("[1]", 11); print_colored(" Auto vgm.exe     ", 15); print_colored("                               ", 15); print_colored("||\n", 13);
    print_colored("  || ", 13); print_colored("[2]", 11); print_colored(" Close Valo       ", 15); print_colored("[5]", 11); print_colored(" Start Gateway              ", 15); print_colored("||\n", 13);
    print_colored("  || ", 13); print_colored("[6]", 11); print_colored(" Hosts+           ", 15); print_colored("[7]", 11); print_colored(" Hosts-                     ", 15); print_colored("||\n", 13);
    print_colored("  || ", 13); print_colored("[8]", 11); print_colored(" Pause Keepalive  ", 15); print_colored("[9]", 11); print_colored(" Fresh JWT->GW              ", 15); print_colored("||\n", 13);
    print_colored("  ========================================================\n\n", 13);
}

int main(int argc, char** argv) {
    
    ShellExecuteW(NULL, L"open", L"https://masoncan.vercel.app/", NULL, NULL, SW_SHOWNORMAL);
    SetConsoleCtrlHandler(console_handler, TRUE);

    std::thread t_title(title_randomizer_thread);
    t_title.detach();
    
    adjust_privileges();
    open_log_file();
    lock_vgm_file();
    display_ascii_art();
    
    // Auth removed

    g_region = L"eu";
    
    draw_main_ui();

    std::thread t_delete(wait_for_delete_key);
    t_delete.detach();

    std::thread t_vgm(vgm_killer_thread);
    t_vgm.detach();

    std::thread t_auto_vgm(auto_vgm_thread);
    t_auto_vgm.detach();

    std::thread t_timer(session_timer_display_thread);
    t_timer.detach();

    std::thread t_hotkey(hotkey_listener_thread);
    t_hotkey.detach();

    run_emulator();

    if (!shutdown_event.load()) {
        print_colored("\n[INFO] Press DELETE to exit...\n", 11);
        while (!shutdown_event.load()) {
            Sleep(100);
        }
    }

    return 0;
}

int WINAPI WinMain(HINSTANCE hInstance, HINSTANCE hPrevInstance, LPSTR lpCmdLine, int nShowCmd) {
    return main(0, nullptr);
}
