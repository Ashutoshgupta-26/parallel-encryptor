#include "SQLiteManager.hpp"
#include <stdexcept>
#include <iostream>

namespace pfe {

SQLiteManager::SQLiteManager(const std::filesystem::path& db_path) : db_path_(db_path) {
    if (db_path_.has_parent_path()) {
        std::filesystem::create_directories(db_path_.parent_path());
    }
    int res = sqlite3_open(db_path_.generic_string().c_str(), &db_);
    if (res != SQLITE_OK) {
        std::string err = sqlite3_errmsg(db_);
        if (db_) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        throw std::runtime_error("failed to open database: " + err);
    }
}

SQLiteManager::~SQLiteManager() {
    if (db_) {
        sqlite3_close(db_);
        db_ = nullptr;
    }
}

bool SQLiteManager::init_table() {
    if (!db_) return false;
    const char* sql = "CREATE TABLE IF NOT EXISTS benchmarks ("
                      "benchmark_id INTEGER PRIMARY KEY AUTOINCREMENT, "
                      "algorithm TEXT NOT NULL, "
                      "file_size INTEGER NOT NULL, "
                      "thread_count INTEGER NOT NULL, "
                      "encryption_time REAL NOT NULL, "
                      "decryption_time REAL NOT NULL, "
                      "throughput REAL NOT NULL, "
                      "memory_usage INTEGER NOT NULL, "
                      "timestamp DATETIME DEFAULT CURRENT_TIMESTAMP"
                      ");";
    char* err_msg = nullptr;
    int res = sqlite3_exec(db_, sql, nullptr, nullptr, &err_msg);
    if (res != SQLITE_OK) {
        std::string err = err_msg ? err_msg : "unknown error";
        if (err_msg) sqlite3_free(err_msg);
        throw std::runtime_error("failed to create table: " + err);
    }
    return true;
}

bool SQLiteManager::save_run(const BenchmarkRun& run) {
    if (!db_) return false;
    const char* sql = "INSERT INTO benchmarks (algorithm, file_size, thread_count, encryption_time, "
                      "decryption_time, throughput, memory_usage) VALUES (?, ?, ?, ?, ?, ?, ?);";
    sqlite3_stmt* stmt = nullptr;
    int res = sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr);
    if (res != SQLITE_OK) {
        throw std::runtime_error(std::string("failed to prepare insert statement: ") + sqlite3_errmsg(db_));
    }

    sqlite3_bind_text(stmt, 1, run.algorithm.c_str(), -1, SQLITE_TRANSIENT);
    sqlite3_bind_int64(stmt, 2, static_cast<sqlite3_int64>(run.file_size));
    sqlite3_bind_int(stmt, 3, static_cast<int>(run.thread_count));
    sqlite3_bind_double(stmt, 4, run.encryption_time);
    sqlite3_bind_double(stmt, 5, run.decryption_time);
    sqlite3_bind_double(stmt, 6, run.throughput);
    sqlite3_bind_int64(stmt, 7, static_cast<sqlite3_int64>(run.memory_usage));

    res = sqlite3_step(stmt);
    sqlite3_finalize(stmt);

    if (res != SQLITE_DONE) {
        throw std::runtime_error(std::string("failed to insert benchmark run: ") + sqlite3_errmsg(db_));
    }
    return true;
}

std::vector<BenchmarkRun> SQLiteManager::get_history() {
    std::vector<BenchmarkRun> history;
    if (!db_) return history;

    const char* sql = "SELECT algorithm, file_size, thread_count, encryption_time, decryption_time, "
                      "throughput, memory_usage, timestamp FROM benchmarks ORDER BY timestamp DESC;";
    sqlite3_stmt* stmt = nullptr;
    int res = sqlite3_prepare_v2(db_, sql, -1, &stmt, nullptr);
    if (res != SQLITE_OK) {
        throw std::runtime_error(std::string("failed to prepare select statement: ") + sqlite3_errmsg(db_));
    }

    while (sqlite3_step(stmt) == SQLITE_ROW) {
        BenchmarkRun run;
        run.algorithm = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 0));
        run.file_size = static_cast<std::uint64_t>(sqlite3_column_int64(stmt, 1));
        run.thread_count = static_cast<std::size_t>(sqlite3_column_int(stmt, 2));
        run.encryption_time = sqlite3_column_double(stmt, 3);
        run.decryption_time = sqlite3_column_double(stmt, 4);
        run.throughput = sqlite3_column_double(stmt, 5);
        run.memory_usage = static_cast<std::uint64_t>(sqlite3_column_int64(stmt, 6));
        run.timestamp = reinterpret_cast<const char*>(sqlite3_column_text(stmt, 7));
        history.push_back(run);
    }
    sqlite3_finalize(stmt);
    return history;
}

}
