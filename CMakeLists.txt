cmake_minimum_required(VERSION 3.22)
project(nostrc C CXX)
set(CMAKE_C_STANDARD 11)
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()
include(FetchContent)
# libsecp256k1 v0.7.1 (MIT), static, schnorrsig + extrakeys modules.
FetchContent_Declare(secp256k1
  URL https://github.com/bitcoin-core/secp256k1/archive/refs/tags/v0.7.1.tar.gz)
set(SECP256K1_ENABLE_MODULE_SCHNORRSIG ON CACHE BOOL "" FORCE)
set(SECP256K1_ENABLE_MODULE_EXTRAKEYS ON CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
set(SECP256K1_BUILD_BENCHMARK OFF CACHE BOOL "" FORCE)
set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(secp256k1)
# LevelDB (BSD-3), static.
FetchContent_Declare(leveldb
  URL https://github.com/google/leveldb/archive/refs/tags/1.23.tar.gz)
set(LEVELDB_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(LEVELDB_BUILD_BENCHMARKS OFF CACHE BOOL "" FORCE)
set(LEVELDB_INSTALL OFF CACHE BOOL "" FORCE)
FetchContent_MakeAvailable(leveldb)
# yyjson (MIT), static, single-file JSON parser.
FetchContent_Declare(yyjson
  URL https://github.com/ibireme/yyjson/archive/refs/tags/0.13.0.tar.gz)
FetchContent_MakeAvailable(yyjson)

# Platform network backend: epoll (Linux/Android),
# WSAPoll (Windows); kqueue (macOS) is a specification
# file only and fails the build loudly until implemented.
if(WIN32)
  set(NET_SRC src/net_windows.c)
elseif(APPLE)
  set(NET_SRC src/net_macos.c)
else()
  set(NET_SRC src/net_linux.c)
endif()
add_library(nostrc SHARED
  src/buf.c src/sha256.c src/sha1.c src/hex.c
  src/config.c ${NET_SRC}
  src/event.c src/store.c src/filter.c src/query.c
  src/count.c src/neg.c src/ws.c src/server.c src/relay.c)
target_include_directories(nostrc PUBLIC include PRIVATE src)
target_link_libraries(nostrc PRIVATE secp256k1 leveldb yyjson)
if(WIN32)
  target_link_libraries(nostrc PRIVATE ws2_32 pthread)
  # Embed the MinGW runtimes: the DLL must not need
  # libstdc++-6.dll or libwinpthread-1.dll next to it.
  target_link_options(nostrc PRIVATE
    -static-libgcc -static-libstdc++)
  target_link_libraries(nostrc PRIVATE
    -Wl,-Bstatic -lwinpthread -Wl,-Bdynamic)
elseif(ANDROID)
  # pthread and libm live inside Android libc.
  target_link_libraries(nostrc PRIVATE m)
else()
  target_link_libraries(nostrc PRIVATE pthread m)
endif()
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(nostrc PRIVATE -O3 -Wall -Wextra -Wno-unused-parameter)
endif()
set_target_properties(nostrc PROPERTIES OUTPUT_NAME nostrc)

add_executable(nostrc-bin src/main.c)
target_link_libraries(nostrc-bin PRIVATE nostrc)
set_target_properties(nostrc-bin PROPERTIES OUTPUT_NAME nostrc)

enable_testing()
add_executable(test_unit tests/test_unit.c)
target_include_directories(test_unit PRIVATE src include)
target_link_libraries(test_unit PRIVATE nostrc yyjson)
add_test(NAME unit COMMAND test_unit)
