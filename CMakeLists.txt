cmake_minimum_required(VERSION 3.10)
project(network_monitor VERSION 1.0.0 LANGUAGES C)

# 设置C标准
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

# 设置构建类型
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# 设置输出目录
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/bin)
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)
set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY ${CMAKE_BINARY_DIR}/lib)

# 包含目录
include_directories(${CMAKE_SOURCE_DIR}/include)

# 查找PCAP库的多种方法
find_package(PkgConfig QUIET)
if(PKG_CONFIG_FOUND)
    pkg_check_modules(PCAP QUIET libpcap)
endif()

if(NOT PCAP_FOUND)
    # 手动查找pcap
    find_path(PCAP_INCLUDE_DIR 
        NAMES pcap.h
        PATHS /usr/include /usr/local/include
    )
    
    find_library(PCAP_LIBRARY 
        NAMES pcap
        PATHS /usr/lib /usr/local/lib
    )
    
    if(PCAP_INCLUDE_DIR AND PCAP_LIBRARY)
        set(PCAP_FOUND TRUE)
        set(PCAP_INCLUDE_DIRS ${PCAP_INCLUDE_DIR})
        set(PCAP_LIBRARIES ${PCAP_LIBRARY})
    endif()
endif()

if(NOT PCAP_FOUND)
    message(FATAL_ERROR "找不到libpcap库。请安装libpcap开发包：
    Ubuntu/Debian: sudo apt install libpcap-dev
    CentOS/RHEL: sudo yum install libpcap-devel
    macOS: brew install libpcap")
endif()

# 查找pthread库
find_package(Threads REQUIRED)

# 源文件列表
set(SOURCES
    src/main.c
    src/capture.c
    src/chain.c
    src/printeth.c
    src/recordconn.c
    src/ip.c
    src/tcp.c
    src/synflood.c
    src/udp.c
)

# 头文件列表
set(HEADERS
    include/capture.h
    include/chain.h
    include/ip.h
    include/model.h
    include/printeth.h
    include/recordconn.h
    include/tcp.h
    include/udp.h
    include/synflood.h
)

# 创建可执行文件
add_executable(network_monitor ${SOURCES} ${HEADERS})

# 链接库
target_link_libraries(network_monitor
    ${PCAP_LIBRARIES}
    Threads::Threads
    m  # 数学库
)

# 包含目录
target_include_directories(network_monitor PRIVATE ${PCAP_INCLUDE_DIRS})

# 添加编译定义
target_compile_definitions(network_monitor PRIVATE 
    _GNU_SOURCE
    NETWORK_MONITOR_VERSION="${PROJECT_VERSION}"
)

# Unix系统特定设置
if(UNIX)
    target_compile_definitions(network_monitor PRIVATE UNIX_SYSTEM)
    
    # 添加系统特定的链接库
    if(${CMAKE_SYSTEM_NAME} MATCHES "Linux")
        target_link_libraries(network_monitor rt)
        target_compile_definitions(network_monitor PRIVATE LINUX_SYSTEM)
    endif()
endif()

# 编译选项
target_compile_options(network_monitor PRIVATE
    -Wall
    -Wextra
    -Wpedantic
    -Wno-unused-parameter
    -fstack-protector-strong
)

# 调试构建选项
if(CMAKE_BUILD_TYPE STREQUAL "Debug")
    target_compile_options(network_monitor PRIVATE 
        -g 
        -O0 
        -DDEBUG
        -fsanitize=address
    )
    target_link_options(network_monitor PRIVATE 
        -fsanitize=address
    )
else()
    target_compile_options(network_monitor PRIVATE 
        -O2 
        -DNDEBUG
    )
endif()

# 安装配置
install(TARGETS network_monitor
    RUNTIME DESTINATION bin
)

install(DIRECTORY include/
    DESTINATION include/network_monitor
    FILES_MATCHING PATTERN "*.h"
)

# 配置文件安装
configure_file(
    "${CMAKE_SOURCE_DIR}/config/network_monitor.conf.in"
    "${CMAKE_BINARY_DIR}/network_monitor.conf"
    @ONLY
)

install(FILES 
    "${CMAKE_BINARY_DIR}/network_monitor.conf"
    DESTINATION etc/network_monitor
)

# 自定义目标
add_custom_target(run
    COMMAND sudo $<TARGET_FILE:network_monitor>
    DEPENDS network_monitor
    COMMENT "运行网络监控程序（需要sudo权限）"
    USES_TERMINAL
)

add_custom_target(debug
    COMMAND sudo gdb $<TARGET_FILE:network_monitor>
    DEPENDS network_monitor
    COMMENT "使用GDB调试网络监控程序"
    USES_TERMINAL
)

add_custom_target(clean-all
    COMMAND ${CMAKE_COMMAND} -E remove_directory ${CMAKE_BINARY_DIR}
    COMMENT "清理所有构建文件"
)

add_custom_target(install-conf
    COMMAND ${CMAKE_COMMAND} -E make_directory /etc/network_monitor
    COMMAND ${CMAKE_COMMAND} -E copy ${CMAKE_BINARY_DIR}/network_monitor.conf /etc/network_monitor/
    COMMENT "安装配置文件到/etc/network_monitor/"
)


# 包配置文件生成
include(CMakePackageConfigHelpers)
write_basic_package_version_file(
    NetworkMonitorConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

# 文档目标
find_package(Doxygen QUIET)
if(DOXYGEN_FOUND)
    configure_file(${CMAKE_SOURCE_DIR}/docs/Doxyfile.in ${CMAKE_BINARY_DIR}/Doxyfile @ONLY)
    add_custom_target(doc
        COMMAND ${DOXYGEN_EXECUTABLE} ${CMAKE_BINARY_DIR}/Doxyfile
        WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
        COMMENT "生成API文档"
        VERBATIM
    )
endif()

# 打印构建信息
message(STATUS "Network Monitor Build Configuration:")
message(STATUS "  Version: ${PROJECT_VERSION}")
message(STATUS "  Build Type: ${CMAKE_BUILD_TYPE}")
message(STATUS "  C Standard: ${CMAKE_C_STANDARD}")
message(STATUS "  Install Prefix: ${CMAKE_INSTALL_PREFIX}")
message(STATUS "  PCAP Include Dirs: ${PCAP_INCLUDE_DIRS}")
message(STATUS "  PCAP Libraries: ${PCAP_LIBRARIES}")