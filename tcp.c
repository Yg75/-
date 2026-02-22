#include <stdio.h>
#include <model.h>
#include <string.h>  
#include <arpa/inet.h>

// TCP数据包处理函数
const unsigned char* tcp_handler(pktcontext* context, const unsigned char* pkt) {
    // 检查指针是否有效
    if (pkt == NULL) {
        return NULL;
    }
    
    // 手动解析TCP头部（避免位域问题）
    tcphdr h;
    
    // 复制TCP头部数据
    memcpy(&h, pkt, sizeof(tcphdr));
    
    // 转换字节序（网络字节序 -> 主机字节序）
    h.src_port = ntohs(h.src_port);
    h.dst_port = ntohs(h.dst_port);
    h.seq = ntohl(h.seq);
    h.ack_seq = ntohl(h.ack_seq);
    h.window = ntohs(h.window);
    h.check = ntohs(h.check);
    h.urg_ptr = ntohs(h.urg_ptr);
    
    // 手动提取数据偏移（TCP头部第12字节的前4位）
    // 第12字节：数据偏移(4位) + 保留(4位)
    unsigned char offset_byte = pkt[12];
    unsigned int data_offset = (offset_byte >> 4) & 0x0F;
    
    if (data_offset < 5) {
        return NULL;
    }
    
    // 设置到结构体中
    h.doff = data_offset;
    
    // 提取标志位（第13字节）
    unsigned char flags_byte = pkt[13];
    h.fin = (flags_byte & 0x01) ? 1 : 0;
    h.syn = (flags_byte & 0x02) ? 1 : 0;
    h.rst = (flags_byte & 0x04) ? 1 : 0;
    h.psh = (flags_byte & 0x08) ? 1 : 0;
    h.ack = (flags_byte & 0x10) ? 1 : 0;
    h.urg = (flags_byte & 0x20) ? 1 : 0;
    
    // 存储到上下文中
    context->tcphdr = h;
    
    // 返回TCP负载部分（跳过TCP头部长度）
    unsigned int tcp_header_len = data_offset * 4;
    return pkt + tcp_header_len;
}

