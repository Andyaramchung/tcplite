
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>

#include "common.h"

int main()
{
    int sockfd;
    struct sockaddr_in server_addr;
    struct sockaddr_in client_addr;

    uint8_t buffer[BUFFER_SIZE];
    tcp_header_t header;

    socklen_t client_len = sizeof(client_addr);
    ssize_t n;

    struct timeval timeout = {10, 0};

    sockfd = socket(AF_INET, SOCK_DGRAM, 0);

    if(sockfd < 0)
    {
        perror("socket");
        return 1;
    }

    setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO,
               &timeout, sizeof(timeout));

    memset(&server_addr, 0, sizeof(server_addr));

    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(PORT);

    if(bind(sockfd, (struct sockaddr *)&server_addr,
            sizeof(server_addr)) < 0)
    {
        perror("bind");
        close(sockfd);
        return 1;
    }

    printf("Receiver listening on UDP port %d.\n", PORT);

    n = recvfrom(sockfd, buffer, sizeof(buffer), 0,
                 (struct sockaddr *)&client_addr, &client_len);

    if(n < 0)
    {
        perror("recvfrom");
        close(sockfd);
        return 1;
    }

    if(deserialize_packet(buffer, n, &header) < 0)
    {
        printf("Invalid packet received.\n");
        close(sockfd);
        return 1;
    }

    if((header.offset_flags & 0x003F) != TCP_SYN)
    {
        printf("Expected SYN packet.\n");
        close(sockfd);
        return 1;
    }

    printf("SYN received: SEQ=%u\n", header.seq_num);

    memset(&header, 0, sizeof(header));

    header.seq_num = INITIAL_ACK;
    header.ack_num = INITIAL_SEQ + 1;
    header.offset_flags = (5 << 12) | TCP_SYN | TCP_ACK;

    serialize_packet(buffer, &header);

    if(sendto(sockfd, buffer, HEADER_SIZE, 0,
              (struct sockaddr *)&client_addr,
              client_len) < 0)
    {
        perror("sendto");
        close(sockfd);
        return 1;
    }

    printf("SYN-ACK sent: SEQ=%u ACK=%u\n",
           header.seq_num, header.ack_num);

    client_len = sizeof(client_addr);

    n = recvfrom(sockfd, buffer, sizeof(buffer), 0,
                 (struct sockaddr *)&client_addr, &client_len);

    if(n < 0)
    {
        perror("recvfrom");
        close(sockfd);
        return 1;
    }

    if(deserialize_packet(buffer, n, &header) < 0)
    {
        printf("Invalid packet received.\n");
        close(sockfd);
        return 1;
    }

    if((header.offset_flags & 0x003F) != TCP_ACK ||
       header.ack_num != INITIAL_ACK + 1)
    {
        printf("Invalid ACK received.\n");
        close(sockfd);
        return 1;
    }

    printf("ACK received: SEQ=%u ACK=%u\n",
           header.seq_num, header.ack_num);

    printf("Connection established.\n");

    n = recvfrom(sockfd, buffer, sizeof(buffer), 0,
                 (struct sockaddr *)&client_addr, &client_len);

    if(n < 0)
    {
        perror("recvfrom");
        close(sockfd);
        return 1;
    }

    if(deserialize_packet(buffer, n, &header) < 0 ||
       (header.offset_flags & 0x003F) != TCP_FIN ||
       header.seq_num != INITIAL_SEQ + 1)
    {
        printf("Invalid FIN received.\n");
        close(sockfd);
        return 1;
    }

    printf("FIN received: SEQ=%u\n", header.seq_num);

    memset(&header, 0, sizeof(header));

    header.seq_num = INITIAL_ACK + 1;
    header.ack_num = INITIAL_SEQ + 2;
    header.offset_flags = (5 << 12) | TCP_ACK;

    serialize_packet(buffer, &header);

    if(sendto(sockfd, buffer, HEADER_SIZE, 0,
              (struct sockaddr *)&client_addr,
              client_len) < 0)
    {
        perror("sendto");
        close(sockfd);
        return 1;
    }

    printf("ACK sent: SEQ=%u ACK=%u\n",
           header.seq_num, header.ack_num);

    memset(&header, 0, sizeof(header));

    header.seq_num = INITIAL_ACK + 1;
    header.ack_num = INITIAL_SEQ + 2;
    header.offset_flags = (5 << 12) | TCP_FIN;

    serialize_packet(buffer, &header);

    if(sendto(sockfd, buffer, HEADER_SIZE, 0,
              (struct sockaddr *)&client_addr,
              client_len) < 0)
    {
        perror("sendto");
        close(sockfd);
        return 1;
    }

    printf("FIN sent: SEQ=%u\n", header.seq_num);

    n = recvfrom(sockfd, buffer, sizeof(buffer), 0,
                 (struct sockaddr *)&client_addr, &client_len);

    if(n < 0)
    {
        perror("recvfrom");
        close(sockfd);
        return 1;
    }

    if(deserialize_packet(buffer, n, &header) < 0 ||
       (header.offset_flags & 0x003F) != TCP_ACK ||
       header.ack_num != INITIAL_ACK + 2)
    {
        printf("Invalid final ACK received.\n");
        close(sockfd);
        return 1;
    }

    printf("Final ACK received: SEQ=%u ACK=%u\n",
           header.seq_num, header.ack_num);

    printf("Connection closed.\n");

    close(sockfd);
    return 0;
}