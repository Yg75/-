#include <stdio.h>
#include <string.h>
#include <pcap.h>
#include <unistd.h>
#include "capture.h"
#include "chain.h"
#include "model.h"

#define MAX_BYTES_PER_PKT 65535
#define PACKET_BUFFER_TIMEOUT 1000

static pcap_t* handle = NULL;
static volatile int keep_capturing = 1;

static void pcap_callback(u_char* user, const struct pcap_pkthdr* hdr, const unsigned char* pkt) {
    (void)user;  // 未使用
    
    pktcontext context;
    visit_chain(&context, pkt);
}

// 设置停止标志
void stop_capture_flag() {
    keep_capturing = 0;
}

int start_capture() {
    pcap_if_t* alldevs = NULL;
    pcap_if_t* dev = NULL;
    char error[256];
    
    // 1. 获取所有网络设备
    if (pcap_findalldevs(&alldevs, error) == -1) {
        printf("错误: 无法查找网络设备: %s\n", error);
        return -1;
    }
    
    if (alldevs == NULL) {
        printf("错误: 未找到可用的网络设备\n");
        return -1;
    }
    
    // 显示所有可用的网络设备
    printf("可用的网络设备:\n");
    int i = 0;
    for (dev = alldevs; dev != NULL; dev = dev->next) {
        printf("%d. %s", ++i, dev->name);
        if (dev->description) {
            printf(" (%s)", dev->description);
        }
        printf("\n");
    }
    
    // 优先使用 "any" 接口（在WSL中兼容性更好）
    pcap_if_t* selected_dev = NULL;
    for (pcap_if_t* d = alldevs; d != NULL; d = d->next) {
        if (strcmp(d->name, "any") == 0) {
            selected_dev = d;
            break;
        }
    }
    
    // 如果没有找到 "any"，尝试找第一个非回环接口
    if (selected_dev == NULL) {
        for (pcap_if_t* d = alldevs; d != NULL; d = d->next) {
            if (!(d->flags & PCAP_IF_LOOPBACK) && 
                strcmp(d->name, "lo") != 0) {
                selected_dev = d;
                break;
            }
        }
    }
    
    // 如果还没有找到，使用第一个接口
    if (selected_dev == NULL) {
        selected_dev = alldevs;
    }
    
    printf("\n使用设备: %s\n", selected_dev->name);

    // 2. 打开设备
    handle = pcap_open_live(selected_dev->name, MAX_BYTES_PER_PKT, 1, PACKET_BUFFER_TIMEOUT, error);
    if (NULL == handle) {
        printf("错误: 无法打开设备 %s: %s\n", selected_dev->name, error);
        pcap_freealldevs(alldevs);
        return -1;
    }
    
    // 释放设备列表
    pcap_freealldevs(alldevs);

    printf("开始抓包... (按 Ctrl+C 退出)\n");
    
    // 3. 非阻塞方式抓包
    keep_capturing = 1;
    while (keep_capturing) {
        // 每次处理10个包
        int result = pcap_dispatch(handle, 10, pcap_callback, NULL);
        
        if (result > 0) {
            // 有包处理，继续循环
        } else if (result == 0) {
            // 没有包，短暂休眠避免CPU占用过高
            usleep(100000);  // 100ms
        } else if (result < 0) {
            // 错误
            printf("抓包错误: %s\n", pcap_geterr(handle));
            break;
        }
    }
    
    return 0;
}

int stop_capture() {
    keep_capturing = 0;
    
    if (NULL != handle) {
        pcap_close(handle);
        handle = NULL;
        printf("停止抓包\n");
    }
    return 0;
}