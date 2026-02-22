#include <model.h>
#include <stdio.h>

// 这是一个示例的责任链节点，打印出解析到的mac地址
const unsigned char* printeth(pktcontext* context, const unsigned char* pkt) {
    (void)pkt;  // 虽然不使用，但为了统一签名保留
    
    printf("MAC地址: %02x:%02x:%02x:%02x:%02x:%02x -> %02x:%02x:%02x:%02x:%02x:%02x\n", 
           context->ethhdr.src_mac[0], context->ethhdr.src_mac[1], context->ethhdr.src_mac[2], 
           context->ethhdr.src_mac[3], context->ethhdr.src_mac[4], context->ethhdr.src_mac[5],
           context->ethhdr.dst_mac[0], context->ethhdr.dst_mac[1], context->ethhdr.dst_mac[2], 
           context->ethhdr.dst_mac[3], context->ethhdr.dst_mac[4], context->ethhdr.dst_mac[5]);
    
    return NULL;  // 返回NULL，因为不需要修改数据包指针
}