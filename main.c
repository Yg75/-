#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <unistd.h>
#include <getopt.h>
#include <sys/stat.h>
#include <errno.h>
#include <time.h>  // 添加time函数声明

#include "capture.h"
#include "chain.h"
#include "recordconn.h"

// 全局变量用于信号处理
static volatile int keep_running = 1;
static char* interface_name = NULL;
static char* filter_expression = NULL;
static int verbose_mode = 0;
static int debug_mode = 0;

// 程序版本信息
#ifndef NETWORK_MONITOR_VERSION
#define NETWORK_MONITOR_VERSION "1.0.0"
#endif

// 命令行选项
static struct option long_options[] = {
    {"help", no_argument, 0, 'h'},
    {"version", no_argument, 0, 'v'},
    {"interface", required_argument, 0, 'i'},
    {"filter", required_argument, 0, 'f'},
    {"verbose", no_argument, 0, 'V'},
    {"debug", no_argument, 0, 'd'},
    {"config", required_argument, 0, 'c'},
    {0, 0, 0, 0}
};

// 信号处理函数
void signal_handler(int sig) {
    (void)sig;
    keep_running = 0;
    printf("\n收到退出信号,正在停止...\n");
    stop_capture_flag();
}

// 显示帮助信息
void show_help(const char* program_name) {
    printf("网络监控系统 v%s\n", NETWORK_MONITOR_VERSION);
    printf("用法: %s [选项]\n\n", program_name);
    printf("选项:\n");
    printf("  -h, --help              显示此帮助信息\n");
    printf("  -v, --version           显示版本信息\n");
    printf("  -i, --interface NAME    指定网络接口名称\n");
    printf("  -f, --filter EXPRESSION 设置抓包过滤表达式\n");
    printf("  -V, --verbose           启用详细输出模式\n");
    printf("  -d, --debug             启用调试模式\n");
    printf("  -c, --config FILE       指定配置文件路径\n");
    printf("\n示例:\n");
    printf("  %s                          # 使用默认设置\n", program_name);
    printf("  %s -i eth0              # 监控eth0接口\n", program_name);
    printf("  %s -f \"tcp port 80\"     # 只监控HTTP流量\n", program_name);
    printf("  %s -V -d                # 详细调试模式\n", program_name);
}

// 显示版本信息
void show_version() {
    printf("网络监控系统 v%s\n", NETWORK_MONITOR_VERSION);
    printf("构建时间: %s %s\n", __DATE__, __TIME__);
#ifdef DEBUG
    printf("构建模式: Debug\n");
#else
    printf("构建模式: Release\n");
#endif
}

// 解析命令行参数
int parse_arguments(int argc, char* argv[]) {
    int opt;
    int option_index = 0;
    
    while ((opt = getopt_long(argc, argv, "hvi:f:Vdc:", long_options, &option_index)) != -1) {
        switch (opt) {
            case 'h':
                show_help(argv[0]);
                return 1;
            case 'v':
                show_version();
                return 1;
            case 'i':
                interface_name = optarg;
                break;
            case 'f':
                filter_expression = optarg;
                break;
            case 'V':
                verbose_mode = 1;
                break;
            case 'd':
                debug_mode = 1;
                break;
            case 'c':
                printf("配置文件支持将在后续版本中实现: %s\n", optarg);
                break;
            case '?':
                fprintf(stderr, "未知选项: %c\n", optopt);
                show_help(argv[0]);
                return -1;
            default:
                fprintf(stderr, "参数解析错误\n");
                show_help(argv[0]);
                return -1;
        }
    }
    return 0;
}

// 验证权限
int check_permissions(const char* program_name) {
    if (geteuid() != 0) {
        fprintf(stderr, "错误: 需要root权限运行此程序\n");
        fprintf(stderr, "请使用 'sudo %s' 运行\n", program_name);
        return -1;
    }
    return 0;
}

// 初始化系统资源
int initialize_system() {
    // 初始化连接记录系统
    // 这里可以添加更多的初始化代码
    
    if (verbose_mode) {
        printf("系统初始化完成\n");
    }
    return 0;
}

// 清理资源
void cleanup_resources() {
    if (verbose_mode) {
        printf("正在清理资源...\n");
    }
    
    // 停止抓包
    stop_capture();
    
    // 显示连接统计
    show_all_connections_stats();
    
    // 释放其他资源
    // 注意：不需要释放argv中的字符串，它们由系统管理
}

// 主程序入口
int main(int argc, char* argv[]) {
    int result = 0;
    
    // 解析命令行参数
    int parse_result = parse_arguments(argc, argv);
    if (parse_result != 0) {
        return parse_result > 0 ? 0 : 1;
    }
    
    // 检查权限
    if (check_permissions(argv[0]) != 0) {
        return 1;
    }
    
    // 设置信号处理
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
#ifdef SIGPIPE
    signal(SIGPIPE, SIG_IGN);
#endif
    
    printf("=== 网络监控系统 v%s 启动 ===\n", NETWORK_MONITOR_VERSION);
    
    if (verbose_mode) {
        printf("接口: %s\n", interface_name ? interface_name : "自动选择");
        printf("过滤器: %s\n", filter_expression ? filter_expression : "无");
        printf("调试模式: %s\n", debug_mode ? "启用" : "禁用");
    }
    
    printf("按 Ctrl+C 退出程序\n");
    
    // 初始化系统
    if (initialize_system() != 0) {
        fprintf(stderr, "系统初始化失败\n");
        return 1;
    }
    
    // 如果指定了接口或过滤器，设置到全局变量
    if (interface_name) {
        // 这里应该将接口名传递给capture模块
        printf("将使用接口: %s\n", interface_name);
    }
    
    if (filter_expression) {
        // 这里应该将过滤表达式传递给capture模块
        printf("过滤表达式: %s\n", filter_expression);
    }
    
    // 构建责任链
    create_chain();
    
    if (verbose_mode) {
        printf("责任链构建完成\n");
    }
    
    // 启动抓包
    printf("开始抓包...\n");
    result = start_capture();
    
    if (result != 0) {
        fprintf(stderr, "抓包启动失败\n");
        cleanup_resources();
        return result;
    }
    
    // 主循环
    printf("监控运行中...\n");
    while (keep_running) {
        sleep(1);
        
        // 可以在这里添加定期的状态报告
        if (verbose_mode && (time(NULL) % 10 == 0)) {
            // 每10秒显示一次简要状态
            static time_t last_status = 0;
            time_t now = time(NULL);
            if (now - last_status >= 10) {
                printf("[状态] 运行时间: %ld 秒\n", now);
                last_status = now;
            }
        }
    }
    
    // 清理资源
    cleanup_resources();
    
    printf("=== 网络监控系统正常退出 ===\n");
    return result;
}