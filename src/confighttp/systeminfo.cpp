/**
 * @file src/confighttp/systeminfo.cpp
 * @brief Authenticated CPU, GPU, adapter, OS and host name inventory for the
 *        Web UI home tiles, and the build identity of the host and the start time of its process (GET /api/version).
 */
#include "systeminfo.h"

#include "src/build_info.h"
#include "src/config.h"
#include "src/confighttp/auth.h"
#include "src/confighttp/common.h"
#include "src/http/client.h"
#include "src/logging.h"

#include <filesystem>
#include <fstream>
#include <sstream>
#ifdef _WIN32
  #include <windows.h>
#endif
#include "src/system_info.h"

using namespace std::literals;

namespace confighttp::systeminfo {
  using json = nlohmann::json;

  namespace {
    void
    getSystemInfo(resp_https_t response, req_https_t request) {
      if (!authenticate(response, request)) return;

      bool refresh = false;
      const auto query = request->parse_query_string();
      const auto found = query.find("refresh");
      if (found != query.end()) refresh = found->second == "1" || found->second == "true";

      try {
        const auto snapshot = ::system_info::sample(config::video.adapter_name, refresh);
        BOOST_LOG(debug) << "System info: "sv << snapshot.nics.size() << " adapters, "sv << snapshot.gpus.size() << " GPUs"sv;
        write_json(response, web::StatusCode::ok, ::system_info::to_json(snapshot));
      }
      catch (const std::exception &error) {
        write_json_error(response, web::StatusCode::internal_server_error, error.what());
      }
    }

    // The build identity (build_info.h): full commit, channel, UTC build time, variant, package. Authenticated like the
    // rest of the API: the panel reads the same fields from the VERSIONINFO of sunshine.exe without a request.
    void
    getVersion(resp_https_t response, req_https_t request) {
      if (!authenticate(response, request)) return;
      auto body = ::build_info::to_json(::build_info::current());
      body["process_started_at"] = ::build_info::process_started_at_utc();
      write_json(response, web::StatusCode::ok, body);
    }
  }  // namespace


    // ---- Child-session control (parent-session bridge at 127.0.0.1:47991) ----
    constexpr const char *session_bridge_authority = "127.0.0.1:47991";

    std::string
    read_local_token() {
      std::filesystem::path token_path = std::filesystem::path(config::sunshine.config_file).parent_path() / "local-auth.token";
      std::ifstream in(token_path, std::ios::binary);
      if (!in) return {};
      std::ostringstream ss;
      ss << in.rdbuf();
      std::string value = ss.str();
      while (!value.empty() && (value.back() == '\r' || value.back() == '\n' || value.back() == ' ' || value.back() == '\t')) value.pop_back();
      size_t start = 0;
      while (start < value.size() && (value[start] == '\r' || value[start] == '\n' || value[start] == ' ' || value[start] == '\t')) ++start;
      return value.substr(start);
    }

    bool
    call_session_bridge(const std::string &method, const std::string &target, const std::string &body, json &out, std::string &error) {
      try {
        web::Client<web::HTTP> client(session_bridge_authority);
        client.config.timeout = 4;
        client.config.timeout_connect = 2;
        web::CaseInsensitiveMultimap headers;
        headers.emplace("Content-Type", "application/json");
        const auto token = read_local_token();
        if (!token.empty()) headers.emplace("X-Sunshine-Local-Token", token);
        auto response = client.request(method, target, body, headers);
        if (!response) {
          error = "session bridge did not respond";
          return false;
        }
        if (!response->status_code.starts_with("200")) {
          error = "session bridge HTTP " + response->status_code;
          if (!response->content.string().empty()) error += ": " + response->content.string();
          return false;
        }
        out = json::parse(response->content.string());
        return true;
      }
      catch (const std::exception &e) {
        error = e.what();
        return false;
      }
    }

    DWORD
    current_session_id() {
#ifdef _WIN32
      DWORD sid = 0;
      ProcessIdToSessionId(GetCurrentProcessId(), &sid);
      return sid;
#else
      return 0;
#endif
    }

    void
    getSessionStatus(resp_https_t response, req_https_t request) {
      if (!authenticate(response, request)) return;
      json result;
      result["core_pid"] = static_cast<unsigned long>(GetCurrentProcessId());
      result["core_session_id"] = static_cast<unsigned long>(current_session_id());
      json bridge;
      std::string error;
      if (call_session_bridge("GET", "/status", "", bridge, error)) {
        result["available"] = true;
        result["bridge"] = bridge;
        const auto child = bridge.contains("child_session_id") && !bridge["child_session_id"].is_null() ? bridge["child_session_id"].get<unsigned long>() : 0ul;
        result["mode"] = child != 0 && child == static_cast<unsigned long>(current_session_id()) ? "child" : "parent";
      }
      else {
        result["available"] = false;
        result["mode"] = "unknown";
        result["error"] = error;
      }
      write_json(response, web::StatusCode::ok, result);
    }

    void
    switchSession(resp_https_t response, req_https_t request) {
      if (!authenticate(response, request)) return;
      json body;
      if (!read_json_body(response, request, body)) return;
      const std::string mode = body.value("mode", "");
      if (mode != "child" && mode != "parent") {
        write_json_error(response, web::StatusCode::bad_request, "mode must be child or parent");
        return;
      }
      json reply;
      std::string error;
      if (!call_session_bridge("POST", "/switch", body.dump(), reply, error)) {
        write_json_error(response, web::StatusCode::service_unavailable, error);
        return;
      }
      write_json(response, web::StatusCode::ok, reply);
    }

  void
  register_routes(https_server_t &server) {
    server.resource["^/api/system/info$"]["GET"] = getSystemInfo;
    server.resource["^/api/version$"]["GET"] = getVersion;
    server.resource["^/api/session/status$"]["GET"] = getSessionStatus;
    server.resource["^/api/session/switch$"]["POST"] = switchSession;
  }
}  // namespace confighttp::systeminfo
