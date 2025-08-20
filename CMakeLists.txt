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
message(STATUS "Source files: ${LIBBETA_SRC}")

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
message(STATUS "Finding OpenSSL...")
find_package(OpenSSL REQUIRED)

message(STATUS "Linking libraries...")
FetchContent_MakeAvailable(sodium simpleble)

add_library(beta SHARED ${LIBBETA_SRC})
target_compile_options(beta PUBLIC -D_DEFAULT_SOURCE)
target_include_directories(beta PUBLIC ${OPENSSL_INCLUDE_DIR})

target_link_libraries(beta PRIVATE sodium simpleble::simpleble-c OpenSSL::SSL OpenSSL::Crypto -lm)

set_target_properties(beta PROPERTIES LINKER_LANGUAGE CXX)
set_target_properties(beta PROPERTIES _POSIX_C_SOURCE 199309L)
set_target_properties(beta PROPERTIES OUTPUT_NAME "libbeta")
add_compile_options(-Wno-implicit-function-declaration) #address this later

# Testing configuration
enable_testing()

# Common test library
add_library(test_common STATIC 
    test/test_common.c
)
target_compile_definitions(test_common 
    PUBLIC
        _POSIX_C_SOURCE=200809L
)
target_include_directories(test_common 
    PUBLIC 
        ${CMAKE_SOURCE_DIR}/test
        ${CMAKE_SOURCE_DIR}/include
)
target_link_libraries(test_common
    PUBLIC
        beta
        OpenSSL::SSL 
        OpenSSL::Crypto 
        pthread)

# Generate test certificates
add_custom_target(gen_test_certs
    COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_BINARY_DIR}/test/certs
    COMMAND openssl genrsa -out ${CMAKE_BINARY_DIR}/test/certs/ca.key 2048
    COMMAND openssl req -x509 -new -nodes -key ${CMAKE_BINARY_DIR}/test/certs/ca.key 
            -sha256 -days 365 -out ${CMAKE_BINARY_DIR}/test/certs/ca.crt
            -subj "/CN=Test CA"
    COMMAND openssl genrsa -out ${CMAKE_BINARY_DIR}/test/certs/server.key 2048
    COMMAND openssl req -new -key ${CMAKE_BINARY_DIR}/test/certs/server.key 
            -out ${CMAKE_BINARY_DIR}/test/certs/server.csr
            -subj "/CN=localhost"
    COMMAND openssl x509 -req -in ${CMAKE_BINARY_DIR}/test/certs/server.csr 
            -CA ${CMAKE_BINARY_DIR}/test/certs/ca.crt 
            -CAkey ${CMAKE_BINARY_DIR}/test/certs/ca.key 
            -CAcreateserial
            -out ${CMAKE_BINARY_DIR}/test/certs/server.crt 
            -days 365 -sha256
    WORKING_DIRECTORY ${CMAKE_SOURCE_DIR}
)

# Main compliance test
add_executable(test_compliance test_compliance.c)
target_link_libraries(test_compliance 
    PRIVATE 
        test_common 
)
add_dependencies(test_compliance gen_test_certs)

# Transport layer test
add_executable(transport_test test/transport_test.c)
target_compile_definitions(transport_test 
    PRIVATE 
        TEST_CERTS_DIR="${CMAKE_BINARY_DIR}/test/certs"
)
target_link_libraries(transport_test 
    PRIVATE 
        test_common 
)
add_dependencies(transport_test gen_test_certs)

# Register tests with CTest
# Add tests and set working directories
add_test(NAME compliance_test COMMAND ${CMAKE_BINARY_DIR}/test_compliance)
add_test(NAME transport_test COMMAND ${CMAKE_BINARY_DIR}/transport_test)

set_tests_properties(compliance_test PROPERTIES
    WORKING_DIRECTORY "${CMAKE_BINARY_DIR}"
    ENVIRONMENT "CTEST_OUTPUT_ON_FAILURE=1"
)

set_tests_properties(transport_test PROPERTIES
    WORKING_DIRECTORY "${CMAKE_BINARY_DIR}"
    ENVIRONMENT "CTEST_OUTPUT_ON_FAILURE=1")

# Set test environment
set_tests_properties(compliance_test transport_test
    PROPERTIES ENVIRONMENT "LD_LIBRARY_PATH=${CMAKE_BINARY_DIR}")

# Create a test target that runs all tests
add_custom_target(check 
    COMMAND ${CMAKE_CTEST_COMMAND} --output-on-failure
    DEPENDS test_compliance transport_test
)

install(TARGETS beta ARCHIVE DESTINATION lib)
install(DIRECTORY include/ DESTINATION include)