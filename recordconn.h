#pragma once

#include <model.h>

/**
 * 连接记录处理函数
 * @param context 包处理上下文
 * @param pkt 数据包指针
 * @return 原数据包指针
 */
const unsigned char* connrecord_handler(pktcontext* context, const unsigned char* pkt);

/**
 * 显示所有连接的详细统计信息
 */
void show_all_connections_stats();
