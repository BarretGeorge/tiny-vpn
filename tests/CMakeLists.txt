# Tests CMakeLists.txt

# 查找测试依赖（可选：使用Google Test）
# find_package(GTest)

# 测试源文件
set(TEST_SOURCES
    test_crypto.cpp
    test_protocol.cpp
    test_device.cpp
)

# 创建测试可执行文件
foreach(test_source ${TEST_SOURCES})
    get_filename_component(test_name ${test_source} NAME_WE)
    add_executable(${test_name} ${test_source})
    target_link_libraries(${test_name} tiny_vpn_lib)
    add_test(NAME ${test_name} COMMAND ${test_name})
endforeach()
