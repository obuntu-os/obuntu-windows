cmake_minimum_required(VERSION 3.20)
project(ObuntuCredentialProvider LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_library(ObuntuCredentialProvider SHARED
    ObuntuCredentialProvider.cpp
    ObuntuCredentialProvider.def
)

set_target_properties(ObuntuCredentialProvider PROPERTIES
    MSVC_RUNTIME_LIBRARY "MultiThreaded"
)

target_link_libraries(ObuntuCredentialProvider PRIVATE
    ole32
    shlwapi
    secur32
    credui
    advapi32
    gdi32
)
