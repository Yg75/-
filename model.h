#pragma once

#include <pcap.h>
#include <arpa/inet.h>  
#include <stdint.h>     
/**
 * 此文件中存放程序中各种数据结构的定义
 */

// 代表一个网络连接
typedef struct conn  {
    // 源ip和目的ip地址
    uint32_t src_ip;
    uint32_t dst_ip;
    // 源端口和目的端口
    uint16_t src_port;
    uint16_t dst_port;
    // 指向下一个连接的指针
    struct conn* next;
    // 连接上传输的总数据量
    uint64_t total_bytes;
} conn;

// 以太网帧头部定义
typedef struct ethhdr {
    // 源mac和目的mac地址
    uint8_t src_mac[6];
    uint8_t dst_mac[6];
    // 以太网类型
    uint16_t ethertype;
} ethhdr;

// ip头部定义，学员需自行查阅资料并定义此结构
typedef struct iphdr {
    uint8_t  ihl:4;          // 头部长度
    uint8_t  version:4;      // 版本
    uint8_t  tos;            // 服务类型
    uint16_t tot_len;        // 总长度
    uint16_t id;             // 标识
    uint16_t frag_off;       // 分片偏移
    uint8_t  ttl;            // 生存时间
    uint8_t  protocol;       // 协议类型
    uint16_t check;          // 校验和
    uint32_t src_ip;         // 源IP地址
    uint32_t dst_ip;         // 目的IP地址
} iphdr;


// tcp头部定义
typedef struct tcphdr {
    uint16_t src_port;       // 源端口
    uint16_t dst_port;       // 目的端口
    uint32_t seq;            // 序列号
    uint32_t ack_seq;        // 确认号
    uint8_t  doff:4;         // 数据偏移
    uint8_t  res1:4;         // 保留
    uint8_t  fin:1;          // FIN标志
    uint8_t  syn:1;          // SYN标志
    uint8_t  rst:1;          // RST标志
    uint8_t  psh:1;          // PSH标志
    uint8_t  ack:1;          // ACK标志
    uint8_t  urg:1;          // URG标志
    uint8_t  res2:2;         // 保留
    uint16_t window;         // 窗口大小
    uint16_t check;          // 校验和
    uint16_t urg_ptr;        // 紧急指针
} tcphdr;


// udp头部定义
typedef struct udphdr {
    uint16_t src_port;       // 源端口
    uint16_t dst_port;       // 目的端口
    uint16_t len;            // 长度
    uint16_t check;          // 校验和
} udphdr;

// 上下文，用于存放责任链每个节点的处理结果
typedef struct pktcontext {
    ethhdr ethhdr;
    iphdr  iphdr;
    tcphdr tcphdr;
    udphdr udphdr;
} pktcontext;
