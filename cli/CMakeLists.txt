# SPDX-License-Identifier: GPL-2.0-only
# Copyright (C) 2026 me-invents

cmake_minimum_required(VERSION 3.16)

# Project version getting
file(READ "${CMAKE_CURRENT_SOURCE_DIR}/../VERSION" TUNSTAR_VERSION)
string(STRIP "${TUNSTAR_VERSION}" TUNSTAR_VERSION)

project("tunstar-cli" VERSION ${TUNSTAR_VERSION} LANGUAGES CXX)

# OS checking
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "This project can only be built on Linux")
endif()

# Architecture checking (64-bit only)
if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "This project can only be built on 64-bit Linux architectures")
endif()

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

set(INC_DIRS
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/config
    ${CMAKE_CURRENT_SOURCE_DIR}/executors
    ${CMAKE_CURRENT_SOURCE_DIR}/tools
)

set(SRC_DIRS
    ${CMAKE_CURRENT_SOURCE_DIR}
    ${CMAKE_CURRENT_SOURCE_DIR}/config
    ${CMAKE_CURRENT_SOURCE_DIR}/executors
    ${CMAKE_CURRENT_SOURCE_DIR}/tools
)

set(HEADERS "")
foreach(dir ${INC_DIRS})
    file(GLOB tmp ${dir}/*.h)
    list(APPEND HEADERS ${tmp})
endforeach()

set(SOURCES "")
foreach(dir ${SRC_DIRS})
    file(GLOB tmp ${dir}/*.cpp)
    list(APPEND SOURCES ${tmp})
endforeach()

set(BINARY_NAME tunstar)

# openSSL
find_package(PkgConfig REQUIRED)
pkg_check_modules(OPENSSL REQUIRED openssl)

add_executable(${BINARY_NAME}
    ${HEADERS}
    ${SOURCES}
)

target_include_directories(${BINARY_NAME}
    PRIVATE
        ${OPENSSL_INCLUDE_DIRS}
        ${INC_DIRS}
)

target_link_libraries(${BINARY_NAME}
    PRIVATE
        ${OPENSSL_LIBRARIES}
)
