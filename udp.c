#include <stdio.h>
#include <model.h>
#include <string.h>  
#include <arpa/inet.h>

// UDP数据包处理函数
const unsigned char* udp_handler(pktcontext* context, const unsigned char* pkt) {
    // 检查指针是否有效
    if (pkt == NULL) {
        return NULL;
    }
    
    // 解析UDP头部
    udphdr h;
    
    // 复制UDP头部数据（固定8字节）
    memcpy(&h, pkt, sizeof(udphdr));
    
    // 转换字节序（网络字节序 -> 主机字节序）
    h.src_port = ntohs(h.src_port);
    h.dst_port = ntohs(h.dst_port);
    h.len = ntohs(h.len);
    h.check = ntohs(h.check);
    
    // 存储到上下文中
    context->udphdr = h;
    
    // 返回UDP负载部分（跳过UDP头部长度，固定8字节）
    return pkt + 8;
}