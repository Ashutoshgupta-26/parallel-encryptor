#pragma once
#include "SQLiteManager.hpp"
#include "ParallelEncryptor.hpp"
#include <vector>
#include <filesystem>
#include <string>

namespace pfe {

class BenchmarkEngine {
private:
    SQLiteManager db_;

public:
    BenchmarkEngine(const std::filesystem::path& db_path);
    ~BenchmarkEngine() = default;

    std::vector<BenchmarkRun> run_comparison(const std::filesystem::path& test_file,
                                             const std::string& password,
                                             const Options& base_options);

    std::vector<BenchmarkRun> get_history() { return db_.get_history(); }
};

}
