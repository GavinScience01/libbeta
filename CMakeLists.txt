cmake_minimum_required(VERSION 3.24)
project(libbeta C CXX)

set(CMAKE_C_STANDARD 99)
set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

include(FetchContent)

include_directories(${CMAKE_SOURCE_DIR}/include)

file(GLOB LIBBETA_SRC
    "${CMAKE_SOURCE_DIR}/src/*.c"
)

set(BUILD_SHARED_LIBS OFF CACHE BOOL "" FORCE)
set(CMAKE_POSITION_INDEPENDENT_CODE ON CACHE BOOL "" FORCE)

set(SIMPLEBLE_ENABLE_C ON CACHE BOOL "" FORCE)

message(STATUS "Libsodium installation...")
FetchContent_Declare(
    sodium
    GIT_REPOSITORY https://github.com/robinlinden/libsodium-cmake.git
    FIND_PACKAGE_ARGS NAMES sodium libsodium
)
set(SODIUM_DISABLE_TESTS ON)
message(STATUS "Libsodium done.")
message(STATUS "SimpleBLE installation...")
FetchContent_Declare(
    simpleble
    GIT_REPOSITORY https://github.com/simpleble/simpleble.git
    GIT_TAG main
    SOURCE_SUBDIR simpleble
    FIND_PACKAGE_ARGS NAMES simpleble
)
FetchContent_GetProperties(simpleble)
if(NOT simpleble_POPULATED)
    FetchContent_Populate(simpleble)
    list(APPEND CMAKE_MODULE_PATH "${simpleble_SOURCE_DIR}/cmake/find")
    add_subdirectory("${simpleble_SOURCE_DIR}/simpleble" "${simpleble_BINARY_DIR}")
endif()
message(STATUS "SimpleBLE done.")
message(STATUS "Linking libraries...")
FetchContent_MakeAvailable(sodium simpleble)

add_library(beta SHARED ${LIBBETA_SRC})
target_compile_options(beta PUBLIC -D_DEFAULT_SOURCE)

target_link_libraries(beta PRIVATE sodium simpleble::simpleble-c)

set_target_properties(beta PROPERTIES LINKER_LANGUAGE CXX)
set_target_properties(beta PROPERTIES OUTPUT_NAME "libbeta")
add_compile_options(-Wno-implicit-function-declaration) #address this later

# Test executable (optional)
if(EXISTS "${CMAKE_SOURCE_DIR}/test_compliance.c")
    add_executable(test_compliance test_compliance.c)
    target_link_libraries(test_compliance beta)
endif()

install(TARGETS beta ARCHIVE DESTINATION lib)
install(DIRECTORY include/ DESTINATION include)