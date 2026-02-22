#pragma once

#include <model.h>

/**
 * UDP数据包处理函数
 * @param context 包处理上下文
 * @param pkt 数据包指针
 * @return UDP负载部分指针
 */
const unsigned char* udp_handler(pktcontext* context, const unsigned char* pkt);