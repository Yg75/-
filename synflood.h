#pragma once

#include <model.h>

/**
 * SYN泛洪攻击检测处理函数
 * @param context 包处理上下文
 * @param pkt 数据包指针
 * @return 原数据包指针
 */
const unsigned char* synflooddetect_handler(pktcontext* context, const unsigned char* pkt);