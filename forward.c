#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <windows.h>

#pragma comment(lib, "ws2_32.lib")
#pragma pack(1)

// ==========================================
//        用户配置区 (只改这里就能换角色)
// ==========================================

// 当前模拟的路由器角色名字
#define ROUTER_NAME "R1"

// 定义路由器的物理接口配置 (模拟 ip address 命令)
// 真正的 RIP 路由器只知道这些，其他的全靠学！
typedef struct {
    char name[20];
    char ip[20];
    char mask[20];
} InterfaceConfig;

// ---------------------------------------------------------
// 如果你要模拟 R1，请用这组配置：
InterfaceConfig MY_INTERFACES[] = {
    {"G0/0.10", "10.0.0.1", "255.255.255.0"},   // 连接 VLAN 10
    {"G0/0.20", "20.0.0.1", "255.255.255.0"},   // 连接 VLAN 20
    {"F1/0",    "40.0.0.1", "255.255.255.252"}, // 连接 R2
    {"F1/1",    "60.0.0.1", "255.255.255.252"}  // 连接 R3
};


// 如果你要模拟 R2，请注释掉上面，打开下面这组：
/*InterfaceConfig MY_INTERFACES[] = {
    {"F0/0", "50.0.0.1", "255.255.255.0"},   // 连接 PC3
    {"F1/0", "40.0.0.2", "255.255.255.252"}, // 连接 R1
    {"F1/1", "70.0.0.2", "255.255.255.252"}  // 连接 R3
};*/

/*InterfaceConfig R3_INTERFACES[] = {
    {"F1/0", "60.0.0.2", "255.255.255.252"}, // 连接 R1
    {"F1/1", "70.0.0.1", "255.255.255.252"}  // 连接 R2
};
*/
// ---------------------------------------------------------

// 计算接口数量
#define INTERFACE_COUNT (sizeof(MY_INTERFACES) / sizeof(InterfaceConfig))

// ==========================================
//        以下是通用的内核代码 (不用动)
// ==========================================

typedef struct {
    unsigned int magic;
    unsigned short version_major;
    unsigned short version_minor;
    int thiszone;
    unsigned int sigfigs;
    unsigned int snaplen;
    unsigned int linktype;
} PcapFileHeader;

typedef struct {
    unsigned int tv_sec;
    unsigned int tv_usec;
    unsigned int caplen;
    unsigned int len;
} PcapPkthdr;

typedef struct {
    unsigned char ver_ihl;
    unsigned char tos;
    unsigned short total_len;
    unsigned short id;
    unsigned short flags_fo;
    unsigned char ttl;
    unsigned char protocol;
    unsigned short checksum;
    unsigned int src_ip;
    unsigned int dst_ip;
} IPHeader;

typedef struct {
    unsigned short src_port;
    unsigned short dst_port;
    unsigned short length;
    unsigned short checksum;
} UDPHeader;

typedef struct {
    unsigned char command;
    unsigned char version;
    unsigned short zero;
} RIPHeader;

typedef struct {
    unsigned short family;
    unsigned short tag;
    unsigned int network;
    unsigned int mask;
    unsigned int next_hop;
    unsigned int metric;
} RIPEntry;

typedef struct {
    unsigned int dest_ip;
    unsigned int mask;
    unsigned int next_hop;
    unsigned int metric;
    char source[10];
    char if_name[20]; // 记录出接口名字
} RouteEntry;

#pragma pack()

#define MAX_ROUTES 100
RouteEntry route_table[MAX_ROUTES];
int route_count = 0;

void ip_to_str(unsigned int ip, char *buffer) {
    unsigned char *p = (unsigned char *)&ip;
    sprintf(buffer, "%d.%d.%d.%d", p[0], p[1], p[2], p[3]);
}

unsigned int calculate_checksum(IPHeader *ip) {
    unsigned short *buffer = (unsigned short *)ip;
    unsigned int sum = 0;
    int size = (ip->ver_ihl & 0x0F) * 4 / 2; 
    ip->checksum = 0;
    for (int i = 0; i < size; i++) {
        sum += buffer[i];
    }
    while (sum >> 16) {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    return ~sum;
}

void print_banner() {
    printf("\n");
    printf("==============================================================\n");
    printf("||           UNIVERSAL ROUTER SIMULATOR (%s)                ||\n", ROUTER_NAME);
    printf("||         Coursework by Student ID: 23042059               ||\n");
    printf("==============================================================\n");
    printf("[SYSTEM] Booting up kernel...\n");
}

// 通用初始化函数：只读取配置数组，不硬编码 IP
void init_interfaces() {
    printf("[CONFIG] Loading Interface Configuration...\n");
    
    for(int i = 0; i < INTERFACE_COUNT; i++) {
        unsigned int ip = inet_addr(MY_INTERFACES[i].ip);
        unsigned int mask = inet_addr(MY_INTERFACES[i].mask);
        
        // 计算网络地址 (IP & Mask)
        unsigned int network = ip & mask;

        // 添加直连路由
        route_table[route_count].dest_ip = network;
        route_table[route_count].mask = mask;
        route_table[route_count].next_hop = 0;
        route_table[route_count].metric = 0;
        strcpy(route_table[route_count].source, "C");
        strcpy(route_table[route_count].if_name, MY_INTERFACES[i].name);
        route_count++;

        printf("   + Interface %-8s IP: %-15s Mask: %-15s [UP]\n", 
               MY_INTERFACES[i].name, MY_INTERFACES[i].ip, MY_INTERFACES[i].mask);
    }
    printf("[CONFIG] Initialization Complete. %d interfaces active.\n\n", route_count);
}

void parse_rip_packet(const unsigned char *payload, int len, unsigned int src_ip) {
    RIPHeader *rip_hdr = (RIPHeader *)payload;
    if (rip_hdr->command != 2 || rip_hdr->version != 2) return;

    int entries_count = (len - 4) / 20;
    RIPEntry *entry = (RIPEntry *)(payload + 4);

    for (int i = 0; i < entries_count; i++) {
        unsigned int network = entry[i].network;
        unsigned int mask = entry[i].mask;
        unsigned int metric = ntohl(entry[i].metric); 
        
        int found = 0;
        for (int j = 0; j < route_count; j++) {
            if (route_table[j].dest_ip == network && route_table[j].mask == mask) {
                found = 1; 
                // RIP 更新逻辑：如果新路由跳数更小，则更新（这里简化处理）
                break;
            }
        }

        if (!found) {
            route_table[route_count].dest_ip = network;
            route_table[route_count].mask = mask;
            route_table[route_count].next_hop = (entry[i].next_hop == 0) ? src_ip : entry[i].next_hop;
            route_table[route_count].metric = metric;
            strcpy(route_table[route_count].source, "R");
            strcpy(route_table[route_count].if_name, "Dynamic"); // 动态学习的接口未知，或需查表匹配

            struct in_addr net_addr, gw_addr;
            net_addr.s_addr = network;
            gw_addr.s_addr = src_ip;
            
            char net_str[20], gw_str[20];
            strcpy(net_str, inet_ntoa(net_addr));
            strcpy(gw_str, inet_ntoa(gw_addr));

            printf("[RIP] New Route Learned: %-15s via %-15s (Metric %d)\n", 
                   net_str, gw_str, metric);
            
            route_count++;
        }
    }
}

int forward_packet(IPHeader *ip, int pkt_num, FILE *fp_log) {
    char src_str[20], dst_str[20];
    ip_to_str(ip->src_ip, src_str);
    ip_to_str(ip->dst_ip, dst_str);

    int best_idx = -1;
    unsigned int max_mask = 0;

    for (int i = 0; i < route_count; i++) {
        if ((ip->dst_ip & route_table[i].mask) == (route_table[i].dest_ip & route_table[i].mask)) {
            if (route_table[i].mask >= max_mask) {
                max_mask = route_table[i].mask;
                best_idx = i;
            }
        }
    }

    if (best_idx == -1) {
        printf("[PKT %02d] DROP    : %-15s -> %-15s (No Route)\n", pkt_num, src_str, dst_str);
        return 0;
    }

    int old_ttl = ip->ttl;
    if (old_ttl <= 1) {
        printf("[PKT %02d] DROP    : TTL Expired\n", pkt_num);
        return 0;
    }
    ip->ttl--;

    unsigned short old_sum = ip->checksum;
    ip->checksum = calculate_checksum(ip);

    char next_hop_str[20];
    unsigned int nh = route_table[best_idx].next_hop;
    if (nh == 0) strcpy(next_hop_str, "Direct Connected");
    else ip_to_str(nh, next_hop_str);

    printf("[PKT %02d] FORWARD : %-15s -> %-15s\n", pkt_num, src_str, dst_str);
    printf("         Action  : TTL(%d->%d) | Checksum(%04X->%04X)\n", 
           old_ttl, ip->ttl, old_sum, ip->checksum);
    printf("         NextHop : %s\n", next_hop_str);

    fprintf(fp_log, "%d\t%s\t%s\tForwarded\tTTL:%d->%d\tNH:%s\n", 
            pkt_num, src_str, dst_str, old_ttl, ip->ttl, next_hop_str);
    
    return 1;
}

int main() {
    WSADATA wsaData;
    WSAStartup(MAKEWORD(2, 2), &wsaData);

    print_banner();

    // 1. 初始化接口 (这是唯一的静态配置，模拟路由器开机)
    init_interfaces();

    FILE *fp = fopen("input.pcap", "rb");
    if (!fp) { printf("[ERROR] input.pcap not found!\n"); return 1; }
    FILE *fp_log = fopen("forwarding_log.txt", "w");
    fprintf(fp_log, "--- ROUTING LOG for Router: %s (Student ID: 23042053) ---\n", ROUTER_NAME);
    fprintf(fp_log, "No.\tSrcIP\t\tDstIP\t\tResult\t\tDetails\n");

    PcapFileHeader fh;
    fread(&fh, sizeof(PcapFileHeader), 1, fp);
    PcapPkthdr ph;
    int count = 0;
    
    printf("[SYSTEM] Starting Packet Processing Engine...\n");
    printf("--------------------------------------------------------------\n");

    while (fread(&ph, sizeof(PcapPkthdr), 1, fp) == 1) {
        count++;
        unsigned char *buf = (unsigned char *)malloc(ph.caplen);
        fread(buf, ph.caplen, 1, fp);

        int eth_len = 14;
        if (buf[12] == 0x81 && buf[13] == 0x00) eth_len = 18;

        IPHeader *ip = (IPHeader *)(buf + eth_len);
        if ((ip->ver_ihl >> 4) != 4) { free(buf); continue; }

        if (ip->dst_ip == inet_addr("224.0.0.9") && ip->protocol == 17) {
            int ip_hdr_len = (ip->ver_ihl & 0x0F) * 4;
            UDPHeader *udp = (UDPHeader *)((char *)ip + ip_hdr_len);
            if (ntohs(udp->dst_port) == 520) {
                unsigned char *rip_data = (unsigned char *)udp + 8;
                int rip_len = ntohs(udp->length) - 8;
                parse_rip_packet(rip_data, rip_len, ip->src_ip);
            }
        }
        else {
             // 简单的过滤器：只显示去往 50.0.0.50 或 回程 10.0.0.10 的包
             if (ip->dst_ip == inet_addr("50.0.0.50") || ip->dst_ip == inet_addr("10.0.0.10")) {
                 forward_packet(ip, count, fp_log);
             }
        }
        free(buf);
    }

    printf("--------------------------------------------------------------\n");
    printf("[SYSTEM] Processing Complete.\n\n");

    printf(">>> Final Routing Table Dump (%s) <<<\n", ROUTER_NAME);
    printf("===================================================================\n");
    printf("Type | Destination     | Mask            | NextHop         | Metric\n");
    printf("-----|-----------------|-----------------|-----------------|-------\n");
    for(int i=0; i<route_count; i++) {
        char dest[20], mask[20], nh[20];
        ip_to_str(route_table[i].dest_ip, dest);
        ip_to_str(route_table[i].mask, mask);
        if(route_table[i].next_hop == 0) strcpy(nh, "Connected");
        else ip_to_str(route_table[i].next_hop, nh);
        
        printf(" %-3s | %-15s | %-15s | %-15s | %d\n", 
               route_table[i].source, dest, mask, nh, route_table[i].metric);
    }
    printf("===================================================================\n");

    fclose(fp);
    fclose(fp_log);
    WSACleanup(); 
    
    printf("\n[SYSTEM] Simulation Halted successfully. Log saved.\n");
    system("pause");
    return 0;
}