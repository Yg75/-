#include <stdio.h>
#include <model.h>
#include <time.h>
#include <string.h>
#include <stdlib.h>
#include <arpa/inet.h>

// SYN攻击检测配置
#define MAX_SYN_PER_IP 10          // 每个IP允许的最大未完成SYN数
#define SYN_TIMEOUT 3              // SYN等待ACK的超时时间（秒）
#define CHECK_INTERVAL 1           // 检查间隔（秒）
#define BLOCK_DURATION 300         // 阻断持续时间（秒）

// 被阻断的IP记录
typedef struct blocked_ip {
    uint32_t ip;                   // 被阻断的IP地址
    time_t block_time;             // 阻断开始时间
    struct blocked_ip* next;       // 下一个节点
} blocked_ip;

// SYN请求记录结构
typedef struct syn_request {
    uint32_t src_ip;               // 源IP地址
    uint16_t src_port;             // 源端口
    uint32_t seq_num;              // 序列号
    time_t timestamp;              // 收到SYN的时间
    struct syn_request* next;      // 下一个节点
} syn_request;

// 全局链表
static syn_request* syn_list = NULL;      // 等待ACK的SYN请求
static blocked_ip* blocked_list = NULL;   // 被阻断的IP列表
static time_t last_check_time = 0;        // 上次检查时间

// 统计被阻断的IP数量（先声明）
static int count_blocked_ips() {
    int count = 0;
    blocked_ip* current = blocked_list;
    while (current) {
        count++;
        current = current->next;
    }
    return count;
}

// 创建新的SYN请求记录
static syn_request* create_syn_request(uint32_t src_ip, uint16_t src_port, uint32_t seq_num) {
    syn_request* req = (syn_request*)malloc(sizeof(syn_request));
    req->src_ip = src_ip;
    req->src_port = src_port;
    req->seq_num = seq_num;
    req->timestamp = time(NULL);
    req->next = NULL;
    return req;
}

// 检查IP是否已被阻断
static int is_ip_blocked(uint32_t ip) {
    blocked_ip* current = blocked_list;
    while (current) {
        if (current->ip == ip) {
            return 1;
        }
        current = current->next;
    }
    return 0;
}

// 阻断IP地址
static void block_ip(uint32_t ip) {
    // 检查是否已阻断
    if (is_ip_blocked(ip)) {
        return;
    }
    
    // 添加到阻断列表
    blocked_ip* new_block = (blocked_ip*)malloc(sizeof(blocked_ip));
    new_block->ip = ip;
    new_block->block_time = time(NULL);
    new_block->next = blocked_list;
    blocked_list = new_block;
    
    // 使用iptables阻断IP（
    struct in_addr addr;
    addr.s_addr = htonl(ip);
    char command[256];
    
    snprintf(command, sizeof(command), 
             "sudo iptables -A INPUT -s %s -j DROP 2>/dev/null", 
             inet_ntoa(addr));
    
    // 执行阻断命令
    system(command);
    
    printf("[SYN防护] 已阻断攻击IP: %s\n", inet_ntoa(addr));
}

// 解除过期的IP阻断
static void unblock_expired_ips() {
    time_t now = time(NULL);
    blocked_ip** ptr = &blocked_list;
    
    while (*ptr) {
        blocked_ip* current = *ptr;
        if (now - current->block_time > BLOCK_DURATION) {
            // 解除阻断
            struct in_addr addr;
            addr.s_addr = htonl(current->ip);
            char command[256];
            
            snprintf(command, sizeof(command), 
                     "sudo iptables -D INPUT -s %s -j DROP 2>/dev/null", 
                     inet_ntoa(addr));
            
            system(command);
            
            printf("[SYN防护] 已解除IP阻断: %s\n", inet_ntoa(addr));
            
            // 从链表中移除
            *ptr = current->next;
            free(current);
        } else {
            ptr = &((*ptr)->next);
        }
    }
}

// 添加SYN请求到链表
static void add_syn_request(uint32_t src_ip, uint16_t src_port, uint32_t seq_num) {
    // 检查IP是否已被阻断
    if (is_ip_blocked(src_ip)) {
        return;
    }
    
    syn_request* new_req = create_syn_request(src_ip, src_port, seq_num);
    new_req->next = syn_list;
    syn_list = new_req;
}

// 在SYN链表中查找并移除对应的请求
static int remove_syn_request(uint32_t src_ip, uint16_t src_port, uint32_t ack_num) {
    syn_request* current = syn_list;
    syn_request* prev = NULL;
    
    while (current) {
        // 检查ACK号是否匹配（ACK = SYN的SEQ + 1）
        if (current->src_ip == src_ip && 
            current->src_port == src_port && 
            ack_num == current->seq_num + 1) {
            
            // 从SYN链表中移除
            if (prev) {
                prev->next = current->next;
            } else {
                syn_list = current->next;
            }
            
            free(current);
            return 1;  // 成功匹配并移除
        }
        prev = current;
        current = current->next;
    }
    
    return 0;  // 未找到匹配的SYN
}

// 清理过期的SYN请求
static void cleanup_expired_syn_requests() {
    time_t now = time(NULL);
    syn_request** ptr = &syn_list;
    
    while (*ptr) {
        syn_request* current = *ptr;
        if (now - current->timestamp > SYN_TIMEOUT) {
            // 移除超时请求
            *ptr = current->next;
            free(current);
        } else {
            ptr = &((*ptr)->next);
        }
    }
}

// 统计每个IP的未完成SYN数量并检测攻击
static void check_syn_flood_attack() {
    time_t now = time(NULL);
    
    // 每秒检查一次
    if (now - last_check_time < CHECK_INTERVAL) {
        return;
    }
    
    last_check_time = now;
    
    // 清理过期请求和解除过期阻断
    cleanup_expired_syn_requests();
    unblock_expired_ips();
    
    // 统计每个IP的未完成SYN数量
    // 使用简单数组统计，实际应该用哈希表提高效率
    int ip_syn_count[256] = {0};
    int ip_list[256];
    int ip_count = 0;
    
    syn_request* current = syn_list;
    while (current) {
        // 使用IP的最后8位作为简单哈希
        uint8_t ip_hash = current->src_ip & 0xFF;
        
        // 如果是新IP，记录到列表
        if (ip_syn_count[ip_hash] == 0) {
            ip_list[ip_count++] = current->src_ip;
        }
        
        ip_syn_count[ip_hash]++;
        current = current->next;
    }
    
    // 检查每个IP是否超过阈值
    for (int i = 0; i < ip_count; i++) {
        uint32_t src_ip = ip_list[i];
        uint8_t ip_hash = src_ip & 0xFF;
        
        if (ip_syn_count[ip_hash] > MAX_SYN_PER_IP) {
            struct in_addr addr;
            addr.s_addr = htonl(src_ip);
            
            printf("[SYN攻击检测] 检测到SYN泛洪攻击: IP %s 有 %d 个未完成SYN请求\n", 
                   inet_ntoa(addr), ip_syn_count[ip_hash]);
            
            // 阻断攻击IP
            block_ip(src_ip);
        }
    }
    
    // 输出统计信息
    int total_syn = 0;
    for (int i = 0; i < 256; i++) {
        total_syn += ip_syn_count[i];
    }
    
    if (total_syn > 0) {
        printf("[SYN防护] 当前监控: %d 个未完成SYN请求, %d 个IP被阻断\n", 
               total_syn, count_blocked_ips());
    }
}

// SYN泛洪攻击检测处理函数
const unsigned char* synflooddetect_handler(pktcontext* context, const unsigned char* pkt) {
    // 只处理TCP包
    if (context->iphdr.protocol != 6) {
        return pkt;
    }
    
    // 处理SYN包
    if (context->tcphdr.syn && !context->tcphdr.ack) {
        uint32_t src_ip = context->iphdr.src_ip;
        uint16_t src_port = context->tcphdr.src_port;
        uint32_t seq_num = context->tcphdr.seq;
        
        add_syn_request(src_ip, src_port, seq_num);
    }
    
    // 处理ACK包（完成三次握手）
    if (context->tcphdr.ack && !context->tcphdr.syn) {
        uint32_t src_ip = context->iphdr.src_ip;
        uint16_t src_port = context->tcphdr.src_port;
        uint32_t ack_num = context->tcphdr.ack_seq;
        
        remove_syn_request(src_ip, src_port, ack_num);
    }
    
    // 定期检查攻击
    check_syn_flood_attack();
    
    return pkt;
}