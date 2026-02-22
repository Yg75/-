#include <stdio.h>
#include <chain.h>
#include <ip.h>
#include <tcp.h>
#include <udp.h>
#include <recordconn.h>
#include <synflood.h>
#include <string.h>
#include <stdlib.h>

chainnode* root = NULL;

// 简单的IP头部查找器
const unsigned char* eth_handler(pktcontext* context, const unsigned char* pkt) {
    // 在数据包中搜索IP头部（版本4，头部长度>=5）
    for (int offset = 0; offset < 48; offset++) {
        unsigned char first_byte = pkt[offset];
        unsigned char version = (first_byte >> 4) & 0x0F;
        unsigned char ihl = first_byte & 0x0F;
        
        if (version == 4 && ihl >= 5) {
            memset(&context->ethhdr, 0, sizeof(ethhdr));
            context->ethhdr.ethertype = 0x0800;  // 标记为IPv4
            
            return pkt + offset;
        }
    }
    
    // 默认返回原指针（让ip_handler自己处理）
    return pkt;
}

static chainnode* newnode(handler h, chainnode* child, chainnode* sibling) {
    chainnode* node = (chainnode*)malloc(sizeof(chainnode));
    node->child = child;
    node->sibling = sibling;
    node->h = h;
    return node;
}

void create_chain() {
    // 恢复完整责任链：处理TCP和UDP
    // ethnode -> ipnode -> (tcpnode -> udpnode) -> connrecord -> synflooddetect
    
    // 1. 创建叶子节点：synflooddetect用于检测syn泛洪攻击
    chainnode* synflooddetect_node = newnode(synflooddetect_handler, NULL, NULL);
    
    // 2. connrecord用于统计连接传输数据量，它的孩子是synflooddetect
    chainnode* connrecord_node = newnode(connrecord_handler, synflooddetect_node, NULL);
    
    // 3. udp节点处理UDP数据包
    chainnode* udp_node = newnode(udp_handler, connrecord_node, NULL);
    
    // 4. tcp节点处理TCP数据包，它的孩子是udp（兄弟关系）
    chainnode* tcp_node = newnode(tcp_handler, udp_node, NULL);
    
    // 5. ip节点处理IP数据包，它的孩子是tcp
    chainnode* ip_node = newnode(ip_handler, tcp_node, NULL);
    
    // 6. eth节点查找IP头部，它的孩子是ip
    chainnode* eth_node = newnode(eth_handler, ip_node, NULL);
    
    // 7. 设置根节点
    root = eth_node;
    
    printf("责任链构建完成！(处理TCP和UDP流量)\n");
}

static void do_visit_chain(chainnode* node, pktcontext* context, const unsigned char* pkt) {
    if (NULL == node) {
        return;
    }
    
    // 访问节点
    const unsigned char* result = node->h(context, pkt);
    
    // 如果节点返回了NULL，表示不继续处理
    if (result == NULL) {
        return;
    }
    
    // 如果节点返回了新的指针，使用它继续处理
    if (result != pkt) {
        pkt = result;
    }
    
    // 递归遍历孩子
    do_visit_chain(node->child, context, pkt);
    // 递归遍历兄弟
    do_visit_chain(node->sibling, context, pkt);
}

void visit_chain(pktcontext* context, const unsigned char* pkt) {
    // 初始化上下文
    memset(context, 0, sizeof(pktcontext));
    
    // 递归的方式遍历树
    do_visit_chain(root, context, pkt);
}