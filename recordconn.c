#include <stdio.h>
#include <model.h>
#include <time.h>
#include <pthread.h>
#include <string.h>
#include <arpa/inet.h>
#include <dirent.h>
#include <unistd.h>
#include <stdlib.h>  

// 记录连接的链表
static conn* conn_chain = NULL;

// 上一次写入文件的时间
static time_t last_time = 0;

// 写入文件的间隔时间（1小时）
#define RECORD_INTERVAL 3600

// 日志文件保留天数
#define LOG_RETENTION_DAYS 7

// 判断是否需要记录日志
#define should_record_connections(last) (time(NULL) - (last) > RECORD_INTERVAL)

// 将字节数转换为易读的格式（KB, MB, GB）
static void format_bytes(unsigned long long bytes, char* buffer, size_t buffer_size) {
    const char* units[] = {"B", "KB", "MB", "GB", "TB"};
    int unit_index = 0;
    double size = (double)bytes;
    
    while (size >= 1024.0 && unit_index < 4) {
        size /= 1024.0;
        unit_index++;
    }
    
    if (unit_index == 0) {
        snprintf(buffer, buffer_size, "%llu %s", bytes, units[unit_index]);
    } else {
        snprintf(buffer, buffer_size, "%.2f %s", size, units[unit_index]);
    }
}

// 查找连接
static conn* find_connection(uint32_t src_ip, uint32_t dst_ip, uint16_t src_port, uint16_t dst_port) {
    conn* current = conn_chain;
    while (current) {
        if (current->src_ip == src_ip &&
            current->dst_ip == dst_ip &&
            current->src_port == src_port &&
            current->dst_port == dst_port) {
            return current;
        }
        current = current->next;
    }
    return NULL;
}

// 创建新连接
static conn* create_connection(uint32_t src_ip, uint32_t dst_ip, uint16_t src_port, uint16_t dst_port) {
    conn* new_conn = (conn*)malloc(sizeof(conn));
    new_conn->src_ip = src_ip;
    new_conn->dst_ip = dst_ip;
    new_conn->src_port = src_port;
    new_conn->dst_port = dst_port;
    new_conn->total_bytes = 0;
    new_conn->next = NULL;
    return new_conn;
}

// 计算数据包的有效载荷长度
static unsigned int calculate_payload_length(pktcontext* context) {
    unsigned int ip_header_len = context->iphdr.ihl * 4;
    unsigned int total_len = context->iphdr.tot_len;
    unsigned int ip_payload_len = total_len - ip_header_len;
    
    // 根据协议类型计算实际应用层数据长度
    if (context->iphdr.protocol == 6) {  // TCP
        unsigned int tcp_header_len = context->tcphdr.doff * 4;
        if (tcp_header_len <= ip_payload_len) {
            return ip_payload_len - tcp_header_len;
        }
    } else if (context->iphdr.protocol == 17) {  // UDP
        // UDP头部固定8字节
        if (8 <= ip_payload_len) {
            return ip_payload_len - 8;
        }
    }
    
    return ip_payload_len;  // 默认返回IP负载长度
}

// 清理旧日志文件
static void cleanup_old_logs() {
    DIR* dir = opendir(".");
    if (!dir) return;
    
    struct dirent* entry;
    time_t now = time(NULL);
    
    while ((entry = readdir(dir)) != NULL) {
        if (strstr(entry->d_name, "connection_log_") && strstr(entry->d_name, ".txt")) {
            // 提取时间戳
            char* timestamp_str = entry->d_name + strlen("connection_log_");
            char* dot = strchr(timestamp_str, '.');
            if (dot) *dot = '\0';
            
            time_t file_time = atol(timestamp_str);
            if (now - file_time > LOG_RETENTION_DAYS * 24 * 3600) {
                remove(entry->d_name);
                printf("[连接记录] 清理旧日志文件: %s\n", entry->d_name);
            }
        }
    }
    
    closedir(dir);
}

// 写入连接信息到日志文件
static void log_connection(FILE* f, conn* c) {
    struct in_addr src_addr, dst_addr;
    src_addr.s_addr = htonl(c->src_ip);
    dst_addr.s_addr = htonl(c->dst_ip);
    
    // 格式化时间
    char time_buf[64];
    time_t now = time(NULL);
    struct tm* tm_info = localtime(&now);
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", tm_info);
    
    // 格式化字节数
    char size_buf[32];
    format_bytes(c->total_bytes, size_buf, sizeof(size_buf));
    
    fprintf(f, "[%s] %s:%d -> %s:%d, 传输总量: %s\n",
            time_buf,
            inet_ntoa(src_addr), c->src_port,
            inet_ntoa(dst_addr), c->dst_port,
            size_buf);
}

// 日志写入线程 - 符合pthread_create要求的签名
static void* log_thread(void* arg) {
    (void)arg;  // 未使用，但为了符合签名保留
    
    time_t now = time(NULL);
    struct tm* tm_info = localtime(&now);
    
    // 按日期创建日志文件
    char filename[256];
    strftime(filename, sizeof(filename), "connection_log_%Y%m%d.txt", tm_info);
    
    // 追加模式打开文件
    FILE* f = fopen(filename, "a");
    if (!f) {
        printf("[连接记录] 无法打开日志文件: %s\n", filename);
        return NULL;
    }
    
    // 写入日志头
    char time_buf[64];
    strftime(time_buf, sizeof(time_buf), "%Y-%m-%d %H:%M:%S", tm_info);
    fprintf(f, "\n=== 连接记录 %s ===\n", time_buf);
    
    // 遍历链表，写入连接信息
    conn* c = conn_chain;
    int count = 0;
    unsigned long long total_bytes = 0;
    
    while (c) {
        log_connection(f, c);
        total_bytes += c->total_bytes;
        c = c->next;
        count++;
    }
    
    // 格式化总字节数
    char total_size_buf[32];
    format_bytes(total_bytes, total_size_buf, sizeof(total_size_buf));
    
    fprintf(f, "=== 总计: %d 个连接, %s ===\n\n", count, total_size_buf);
    fclose(f);
    
    // 格式化输出信息
    char display_size_buf[32];
    format_bytes(total_bytes, display_size_buf, sizeof(display_size_buf));
    
    printf("[连接记录] 已记录 %d 个连接到 %s，总传输量: %s\n", 
           count, filename, display_size_buf);
    
    // 清理旧日志
    cleanup_old_logs();
    
    return NULL;
}

// 启动日志写入线程
static void log_connections() {
    pthread_t tid;
    pthread_create(&tid, NULL, log_thread, NULL);
    pthread_detach(tid);
}

// 实时显示连接统计信息（可选功能）
static void show_connection_stats() {
    static time_t last_show_time = 0;
    time_t now = time(NULL);
    
    // 每10秒显示一次统计信息
    if (now - last_show_time < 10) {
        return;
    }
    
    last_show_time = now;
    
    // 统计连接信息
    conn* c = conn_chain;
    int total_connections = 0;
    unsigned long long total_bytes = 0;
    
    while (c) {
        total_connections++;
        total_bytes += c->total_bytes;
        c = c->next;
    }
    
    if (total_connections > 0) {
        char size_buf[32];
        format_bytes(total_bytes, size_buf, sizeof(size_buf));
        
        // 获取当前时间
        char time_buf[64];
        struct tm* tm_info = localtime(&now);
        strftime(time_buf, sizeof(time_buf), "%H:%M:%S", tm_info);
        
        printf("[流量监控] %s - 活跃连接: %d, 总流量: %s\n", 
               time_buf, total_connections, size_buf);
    }
}

// 显示所有连接的详细统计信息（按IP汇总）
void show_all_connections_stats() {
    printf("\n=== 连接统计汇总 ===\n");
    
    if (conn_chain == NULL) {
        printf("没有记录到任何连接\n");
        return;
    }
    
    // 按源IP统计
    printf("\n按源IP统计:\n");
    printf("%-20s %-10s %s\n", "源IP", "连接数", "总流量");
    printf("%-20s %-10s %s\n", "-------------------", "----------", "----------------");
    
    // 简单的统计方法：遍历链表，按IP分组
    conn* current = conn_chain;
    int total_connections = 0;
    unsigned long long total_all_bytes = 0;
    
    while (current) {
        // 统计这个IP的所有连接
        uint32_t src_ip = current->src_ip;
        int ip_connections = 0;
        unsigned long long ip_total_bytes = 0;
        
        conn* temp = conn_chain;
        while (temp) {
            if (temp->src_ip == src_ip) {
                ip_connections++;
                ip_total_bytes += temp->total_bytes;
            }
            temp = temp->next;
        }
        
        // 显示这个IP的统计
        struct in_addr addr;
        addr.s_addr = htonl(src_ip);
        char size_buf[32];
        format_bytes(ip_total_bytes, size_buf, sizeof(size_buf));
        
        printf("%-20s %-10d %s\n", inet_ntoa(addr), ip_connections, size_buf);
        
        total_connections += ip_connections;
        total_all_bytes += ip_total_bytes;
        
        // 跳过已经统计过的相同IP
        conn* next_ip = current;
        while (next_ip && next_ip->src_ip == src_ip) {
            next_ip = next_ip->next;
        }
        current = next_ip;
    }
    
    // 显示总计
    char total_size_buf[32];
    format_bytes(total_all_bytes, total_size_buf, sizeof(total_size_buf));
    
    printf("\n总计: %d 个连接, %s\n", total_connections, total_size_buf);
    
    // 显示详细的连接信息
    printf("\n详细连接信息:\n");
    printf("%-20s %-8s %-20s %-8s %s\n", "源IP", "端口", "目的IP", "端口", "流量");
    printf("%-20s %-8s %-20s %-8s %s\n", "-------------------", "--------", "-------------------", "--------", "----------------");
    
    current = conn_chain;
    while (current) {
        struct in_addr src_addr, dst_addr;
        src_addr.s_addr = htonl(current->src_ip);
        dst_addr.s_addr = htonl(current->dst_ip);
        
        char size_buf[32];
        format_bytes(current->total_bytes, size_buf, sizeof(size_buf));
        
        printf("%-20s %-8d %-20s %-8d %s\n",
               inet_ntoa(src_addr), current->src_port,
               inet_ntoa(dst_addr), current->dst_port,
               size_buf);
        
        current = current->next;
    }
    
    printf("\n=== 统计结束 ===\n");
}

// 连接记录处理函数
const unsigned char* connrecord_handler(pktcontext* context, const unsigned char* pkt) {
    // 只处理TCP和UDP连接
    if (context->iphdr.protocol != 6 && context->iphdr.protocol != 17) {
        return pkt;
    }
    
    // 获取连接四元组
    uint32_t src_ip = context->iphdr.src_ip;
    uint32_t dst_ip = context->iphdr.dst_ip;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    
    if (context->iphdr.protocol == 6) {  // TCP
        src_port = context->tcphdr.src_port;
        dst_port = context->tcphdr.dst_port;
    } else if (context->iphdr.protocol == 17) {  // UDP
        src_port = context->udphdr.src_port;
        dst_port = context->udphdr.dst_port;
    }
    
    // 查找或创建连接
    conn* existing_conn = find_connection(src_ip, dst_ip, src_port, dst_port);
    
    if (existing_conn) {
        // 更新现有连接的传输字节数
        unsigned int payload_len = calculate_payload_length(context);
        existing_conn->total_bytes += payload_len;
    } else {
        // 创建新连接
        conn* new_conn = create_connection(src_ip, dst_ip, src_port, dst_port);
        new_conn->next = conn_chain;
        conn_chain = new_conn;
        
        // 初始化传输量
        unsigned int payload_len = calculate_payload_length(context);
        new_conn->total_bytes = payload_len;
    }
    
    // 显示实时统计信息
    show_connection_stats();
    
    // 定期写入日志（每小时一次）
    if (last_time == 0) {
        last_time = time(NULL);
    } else if (should_record_connections(last_time)) {
        last_time = time(NULL);
        log_connections();
    }

    return pkt;
}