cmake_minimum_required(VERSION 3.20)
project(observare C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_compile_options(-Wall -Wextra -Wpedantic)

add_executable(observare
    src/main.c
    src/cli/cli.c
    src/collector/ptrace.c
    src/syscall/syscall.c
    src/events/event.c
    src/events/processor.c
    src/process/process.c
    src/detection/detection.c
    src/lua/lua_engine.c
)

target_include_directories(observare PRIVATE src)
find_package(PkgConfig REQUIRED)
pkg_check_modules(LUA REQUIRED lua5.4)
target_include_directories(observare PRIVATE ${LUA_INCLUDE_DIRS})
target_link_libraries(observare PRIVATE ${LUA_LIBRARIES})
