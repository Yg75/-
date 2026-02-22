#pragma once

#include <model.h>


/**
 * 责任链每个节点的处理函数指针
 * @param context 包处理上下文，存放每个节点的处理结果
 * @param pkt 包数据
 * @return 返回处理后的数据，比如ethhandler会返回指向以太网帧的负载数据部分的指针给后继节点
 */
typedef const unsigned char*(*handler)(pktcontext* context, const unsigned char* pkt);

/**
 * 责任链节点，采用孩子/兄弟表示法
 */
typedef struct chainnode {
    handler h;
    struct chainnode* child;
    struct chainnode* sibling;
} chainnode;

/**
 * 创建责任链
 */
void create_chain();

/**
 * 责任链模块暴露给其它模块的接口，用于将捕获的数据包在责任链上传递并处理
 * @param context 存放处理结果的上下文
 * @param pkt 捕获的数据包
 */
void visit_chain(pktcontext* context, const unsigned char* pkt);