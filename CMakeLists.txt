cmake_minimum_required(VERSION 3.20)
project(ParallelFileEncryptor VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
find_package(OpenSSL 3.0 REQUIRED)
find_package(Threads REQUIRED)
find_package(ZLIB REQUIRED)
find_package(SQLite3 REQUIRED)

# Manually find LZ4
find_path(LZ4_INCLUDE_DIR NAMES lz4.h)
find_library(LZ4_LIBRARY NAMES lz4)
if(NOT LZ4_INCLUDE_DIR OR NOT LZ4_LIBRARY)
    message(FATAL_ERROR "LZ4 library or headers not found!")
endif()

add_library(pfe_core
    src/ThreadPool.cpp src/EncryptionEngine.cpp src/FileManager.cpp
    src/Logger.cpp src/Progress.cpp src/ParallelEncryptor.cpp
    src/AlgorithmFactory.cpp src/CompressionEngine.cpp src/FolderScanner.cpp
    src/JobScheduler.cpp src/SQLiteManager.cpp src/BenchmarkEngine.cpp)
target_include_directories(pfe_core PUBLIC include PRIVATE ${LZ4_INCLUDE_DIR})
target_link_libraries(pfe_core PUBLIC OpenSSL::Crypto Threads::Threads ZLIB::ZLIB SQLite::SQLite3 ${LZ4_LIBRARY})
if(MSVC)
  target_compile_options(pfe_core PRIVATE /W4 /permissive-)
else()
  target_compile_options(pfe_core PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_executable(encryptor src/main.cpp)
target_link_libraries(encryptor PRIVATE pfe_core)

include(CTest)
if(BUILD_TESTING)
  add_executable(pfe_tests tests/tests.cpp)
  target_link_libraries(pfe_tests PRIVATE pfe_core)
  add_test(NAME pfe_tests COMMAND pfe_tests)
endif()

install(TARGETS encryptor RUNTIME DESTINATION bin)
