#include "Progress.hpp"
#include <algorithm>
#include <iomanip>
#include <iostream>

namespace pfe {
Progress::Progress(std::uint64_t c,std::uint64_t b,bool e):total_chunks_(c),total_bytes_(b),enabled_(e),start_(std::chrono::steady_clock::now()),last_(start_){}
void Progress::add(std::uint64_t n){bytes_+=n;++chunks_;if(!enabled_)return;std::lock_guard lock(mutex_);auto now=std::chrono::steady_clock::now();if(now-last_>std::chrono::milliseconds(150)||chunks_==total_chunks_){last_=now;render(false);}}
void Progress::render(bool final){double seconds=std::max(0.001,std::chrono::duration<double>(std::chrono::steady_clock::now()-start_).count());auto done=bytes_.load(std::memory_order_relaxed);double fraction=std::clamp(total_bytes_?double(done)/double(total_bytes_):1.0,0.0,1.0);int filled=static_cast<int>(fraction*30);double mib=double(done)/(1024*1024);double rate=mib/seconds;double eta=rate>0?(double(total_bytes_>done?total_bytes_-done:0)/(1024*1024))/rate:0;std::cerr<<'\r'<<'['<<std::string(filled,'#')<<std::string(30-filled,'-')<<"] "<<std::setw(3)<<int(fraction*100)<<"% "<<chunks_<<'/'<<total_chunks_<<"  "<<std::fixed<<std::setprecision(1)<<rate<<" MiB/s  ETA "<<std::setprecision(0)<<eta<<'s'<<(final?"\n":"")<<std::flush;}
void Progress::finish(){if(enabled_){std::lock_guard lock(mutex_);render(true);}}
}
