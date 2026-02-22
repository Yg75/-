#include <stdio.h>
#include <model.h>
#include <string.h>  
#include <arpa/inet.h>

// IP数据包处理函数
const unsigned char* ip_handler(pktcontext* context, const unsigned char* pkt) {
    // 检查指针是否有效
    if (pkt == NULL) {
        return NULL;
    }
    
    // 解析IP头部
    iphdr h;
    
    // 复制IP头部数据（至少20字节）
    memcpy(&h, pkt, sizeof(iphdr));
    
    // 检查IP版本
    if (h.version != 4) {
        return NULL;
    }
    
    // 检查头部长度
    if (h.ihl < 5) {
        return NULL;
    }
    
    // 转换字节序（网络字节序 -> 主机字节序）
    h.src_ip = ntohl(h.src_ip);
    h.dst_ip = ntohl(h.dst_ip);
    h.tot_len = ntohs(h.tot_len);
    h.id = ntohs(h.id);
    h.frag_off = ntohs(h.frag_off);
    h.check = ntohs(h.check);
    
    // 存储到上下文中
    context->iphdr = h;
    
    // 检查协议类型（TCP=6, UDP=17）
    if (h.protocol != 6 && h.protocol != 17) {
        return NULL;
    }
    
    // 返回IP负载部分（跳过IP头部长度）
    unsigned int ip_header_len = h.ihl * 4;
    return pkt + ip_header_len;
}