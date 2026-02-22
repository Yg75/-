#pragma once

// 开始抓包
int start_capture();

// 结束抓包，释放资源
int stop_capture();

// 设置停止标志（用于信号处理）
void stop_capture_flag();
