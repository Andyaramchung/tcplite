#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>

#include "common.h"

#define SERVER_IP "10.0.0.2"

int main(int argc, char *argv[])
{

    int sockfd;
    FILE *input;
    struct sockaddr_in server_addr;
    uint8_t buffer[BUFFER_SIZE];
    tcp_header_t header;
    ssize_t n;
    size_t bytes_read;
    uint32_t seq_num;
    struct timeval timeout = {10, 0};

    if(argc != 2)
    {
        fprintf(stderr, "Usage: %s <input_file>\n", argv[0]);
        return 1;
    }
    
    input = fopen(argv[1], "rb");

    if(input == NULL)
    {
        perror("fopen");
        return 1;
    }

    sockfd = socket(AF_INET, SOCK_DGRAM, 0);

    if(sockfd < 0)
    {
        perror("socket");
        fclose(input);
        return 1;
    }

    setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO,
               &timeout, sizeof(timeout));

    memset(&server_addr, 0, sizeof(server_addr));

    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(PORT);

    if(inet_pton(AF_INET, SERVER_IP, &server_addr.sin_addr) <= 0)
    {
        perror("inet_pton");
        fclose(input);
        close(sockfd);
        return 1;
    }

    memset(&header, 0, sizeof(header));

    header.seq_num = INITIAL_SEQ;
    header.offset_flags = (5 << 12) | TCP_SYN;

    serialize_packet(buffer, &header);

    if(sendto(sockfd, buffer, HEADER_SIZE, 0,
              (struct sockaddr *)&server_addr,
              sizeof(server_addr)) < 0)
    {
        perror("sendto");
        fclose(input);
        close(sockfd);
        return 1;
    }

    printf("SYN sent: SEQ=%u\n", header.seq_num);

    n = recvfrom(sockfd, buffer, sizeof(buffer), 0, NULL, NULL);

    if(n < 0)
    {
        perror("recvfrom");
        fclose(input);
        close(sockfd);
        return 1;
    }

    if(deserialize_packet(buffer, n, &header) < 0 ||
       (header.offset_flags & 0x003F) != (TCP_SYN | TCP_ACK) ||
       header.ack_num != INITIAL_SEQ + 1)
    {
        printf("Invalid SYN-ACK received.\n");
        fclose(input);
        close(sockfd);
        return 1;
    }

    printf("SYN-ACK received: SEQ=%u ACK=%u\n",
           header.seq_num, header.ack_num);

    memset(&header, 0, sizeof(header));

    header.seq_num = INITIAL_SEQ + 1;
    header.ack_num = INITIAL_ACK + 1;
    header.offset_flags = (5 << 12) | TCP_ACK;

    serialize_packet(buffer, &header);

    if(sendto(sockfd, buffer, HEADER_SIZE, 0,
              (struct sockaddr *)&server_addr,
              sizeof(server_addr)) < 0)
    {
        perror("sendto");
        fclose(input);
        close(sockfd);
        return 1;
    }

    printf("ACK sent: SEQ=%u ACK=%u\n",
           header.seq_num, header.ack_num);

    printf("Connection established.\n");

    seq_num = INITIAL_SEQ + 1;

    while((bytes_read = fread(buffer + HEADER_SIZE, 1,
                              MAX_PAYLOAD, input)) > 0)
    {
        memset(&header, 0, sizeof(header));

        header.seq_num = seq_num;
        header.ack_num = INITIAL_ACK + 1;
        header.offset_flags = (5 << 12);

        serialize_packet(buffer, &header);

        if(sendto(sockfd, buffer, HEADER_SIZE + bytes_read, 0,
                  (struct sockaddr *)&server_addr,
                  sizeof(server_addr)) < 0)
        {
            perror("sendto");
            fclose(input);
            close(sockfd);
            return 1;
        }

        printf("Data sent: SEQ=%u LEN=%zu\n",
               seq_num, bytes_read);

        seq_num += bytes_read;
    }

    if(ferror(input))
    {
        perror("fread");
        fclose(input);
        close(sockfd);
        return 1;
    }

    fclose(input);

    printf("File transmission complete.\n");

    memset(&header, 0, sizeof(header));

    header.seq_num = seq_num;
    header.ack_num = INITIAL_ACK + 1;
    header.offset_flags = (5 << 12) | TCP_FIN;

    serialize_packet(buffer, &header);

    if(sendto(sockfd, buffer, HEADER_SIZE, 0,
              (struct sockaddr *)&server_addr,
              sizeof(server_addr)) < 0)
    {
        perror("sendto");
        close(sockfd);
        return 1;
    }

    printf("FIN sent: SEQ=%u\n", header.seq_num);

    n = recvfrom(sockfd, buffer, sizeof(buffer), 0, NULL, NULL);

    if(n < 0)
    {
        perror("recvfrom");
        close(sockfd);
        return 1;
    }

    if(deserialize_packet(buffer, n, &header) < 0 ||
       (header.offset_flags & 0x003F) != TCP_ACK ||
       header.ack_num != seq_num + 1)
    {
        printf("Invalid ACK received.\n");
        close(sockfd);
        return 1;
    }

    printf("ACK received: SEQ=%u ACK=%u\n",
           header.seq_num, header.ack_num);

    n = recvfrom(sockfd, buffer, sizeof(buffer), 0, NULL, NULL);

    if(n < 0)
    {
        perror("recvfrom");
        close(sockfd);
        return 1;
    }

    if(deserialize_packet(buffer, n, &header) < 0 ||
       (header.offset_flags & 0x003F) != TCP_FIN ||
       header.seq_num != INITIAL_ACK + 1)
    {
        printf("Invalid FIN received.\n");
        close(sockfd);
        return 1;
    }

    printf("FIN received: SEQ=%u\n", header.seq_num);

    memset(&header, 0, sizeof(header));

    header.seq_num = seq_num + 1;
    header.ack_num = INITIAL_ACK + 2;
    header.offset_flags = (5 << 12) | TCP_ACK;

    serialize_packet(buffer, &header);

    if(sendto(sockfd, buffer, HEADER_SIZE, 0,
              (struct sockaddr *)&server_addr,
              sizeof(server_addr)) < 0)
    {
        perror("sendto");
        close(sockfd);
        return 1;
    }

    printf("Final ACK sent: SEQ=%u ACK=%u\n",
           header.seq_num, header.ack_num);

    printf("Connection closed.\n");

    close(sockfd);
    return 0;
}