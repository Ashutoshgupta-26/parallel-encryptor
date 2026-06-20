#include "FolderScanner.hpp"
#include <fstream>
#include <stdexcept>
#include <algorithm>

namespace pfe {

void FolderScanner::scan(const std::filesystem::path& root_path,
                         std::vector<std::filesystem::path>& files,
                         std::vector<std::filesystem::path>& dirs) {
    if (!std::filesystem::exists(root_path)) {
        throw std::runtime_error("root path does not exist: " + root_path.string());
    }
    if (!std::filesystem::is_directory(root_path)) {
        throw std::runtime_error("root path is not a directory: " + root_path.string());
    }

    for (const auto& entry : std::filesystem::recursive_directory_iterator(root_path)) {
        if (std::filesystem::is_directory(entry.status())) {
            dirs.push_back(entry.path());
        } else if (std::filesystem::is_regular_file(entry.status())) {
            files.push_back(entry.path());
        }
    }
}

void FolderScanner::write_metadata(const std::filesystem::path& metadata_path,
                                   const std::filesystem::path& root_path,
                                   const std::vector<std::filesystem::path>& files,
                                   const std::vector<std::filesystem::path>& dirs) {
    std::ofstream out(metadata_path);
    if (!out) {
        throw std::runtime_error("cannot create folder metadata file: " + metadata_path.string());
    }

    for (const auto& dir : dirs) {
        auto rel = std::filesystem::relative(dir, root_path).generic_string();
        out << "DIR:" << rel << "\n";
    }

    for (const auto& file : files) {
        auto rel = std::filesystem::relative(file, root_path).generic_string();
        out << "FILE:" << rel << "\n";
    }
}

void FolderScanner::read_metadata(const std::filesystem::path& metadata_path,
                                  std::vector<std::string>& files,
                                  std::vector<std::string>& dirs) {
    std::ifstream in(metadata_path);
    if (!in) {
        throw std::runtime_error("cannot open folder metadata file: " + metadata_path.string());
    }

    std::string line;
    while (std::getline(in, line)) {
        if (line.rfind("DIR:", 0) == 0) {
            dirs.push_back(line.substr(4));
        } else if (line.rfind("FILE:", 0) == 0) {
            files.push_back(line.substr(5));
        }
    }
}

}
