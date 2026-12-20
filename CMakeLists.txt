cmake_minimum_required(VERSION 3.20)
project(observare C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

add_compile_options(-Wall -Wextra -Wpedantic)

add_executable(observare
    src/main.c
    src/collector/ptrace.c
    src/syscall/syscall.c
    src/events/event.c
    src/events/processor.c
    src/process/process.c
    src/detection/detection.c
)
target_include_directories(observare PRIVATE src)