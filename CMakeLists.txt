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

# ---- tests ----
enable_testing()

foreach(prog file_access failed_open spawn_child spawn_shell priv_attempt)
    add_executable(${prog} tests/programs/${prog}.c)
endforeach()

foreach(t file_access failed_open process_create shell_exec privilege lua_rules)
    add_test(NAME ${t}
        COMMAND sh ${CMAKE_SOURCE_DIR}/tests/integration/${t}.sh
                $<TARGET_FILE:observare> ${CMAKE_BINARY_DIR})
endforeach()

# ---- unit tests ----
add_executable(test_syscall tests/unit/test_syscall.c src/syscall/syscall.c)
add_executable(test_process tests/unit/test_process.c src/process/process.c)
foreach(t test_syscall test_process)
    target_include_directories(${t} PRIVATE src)
    add_test(NAME ${t} COMMAND ${t})
endforeach()
