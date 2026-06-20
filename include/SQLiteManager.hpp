#pragma once
#include <string>
#include <vector>
#include <filesystem>
#include <sqlite3.h>

namespace pfe {

struct BenchmarkRun {
    std::string algorithm;
    std::uint64_t file_size = 0;
    std::size_t thread_count = 0;
    double encryption_time = 0.0;
    double decryption_time = 0.0;
    double throughput = 0.0;
    std::uint64_t memory_usage = 0;
    std::string timestamp = "";
};

class SQLiteManager {
private:
    sqlite3* db_ = nullptr;
    std::filesystem::path db_path_;

public:
    SQLiteManager(const std::filesystem::path& db_path);
    ~SQLiteManager();

    bool init_table();
    bool save_run(const BenchmarkRun& run);
    std::vector<BenchmarkRun> get_history();
};

}
