#include "Logger.hpp"
#include <chrono>
#include <iomanip>
#include <sstream>
#include <thread>

namespace pfe {
Logger::Logger(const std::filesystem::path& p){if(p.has_parent_path())std::filesystem::create_directories(p.parent_path());out_.open(p,std::ios::app);}
void Logger::line(std::string_view level,std::string_view msg){
    std::lock_guard lock(mutex_);if(!out_)return;
    auto now=std::chrono::system_clock::now();auto t=std::chrono::system_clock::to_time_t(now);
    std::tm buf{};
#ifdef _WIN32
    localtime_s(&buf,&t);
#else
    localtime_r(&t,&buf);
#endif
    out_<<std::put_time(&buf,"%Y-%m-%d %H:%M:%S")<<" ["<<level<<"] "<<msg<<'\n';
}
void Logger::chunk(std::string_view op,std::uint64_t id,double ms){std::ostringstream s;s<<"thread="<<std::this_thread::get_id()<<" operation="<<op<<" chunk="<<id<<" duration_ms="<<std::fixed<<std::setprecision(2)<<ms;line("INFO",s.str());}
void Logger::error(std::string_view m){line("ERROR",m);}
}
