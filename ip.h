#pragma once

#include <model.h>

/**
 * IP数据包处理函数
 * @param context 包处理上下文
 * @param pkt 数据包指针
 * @return 指向IP负载部分的指针
 */
const unsigned char* ip_handler(pktcontext* context, const unsigned char* pkt);