cmake_minimum_required(VERSION 3.29)
project(traversal-server LANGUAGES CXX)

add_executable(traversal-server main.cc)
znet_apply_cxx_standard(traversal-server)
target_link_libraries(traversal-server PRIVATE znet cxxopts)
