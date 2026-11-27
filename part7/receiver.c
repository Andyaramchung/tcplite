#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>

#include "common.h"

int main(int argc, char *argv[])
{
    int sockfd;
    FILE *output;
    struct sockaddr_in server_addr;
    struct sockaddr_in client_addr;
    uint8_t buffer[BUFFER_SIZE];
    tcp_header_t header;
    socklen_t client_len;
    ssize_t n;
    size_t payload_len;
    uint32_t expected_seq;
    struct timeval timeout = {10, 0};

    const char *output_name = "received.bin";

    if(argc > 2)
    {
        fprintf(stderr, "Usage: %s [output_file]\n", argv[0]);
        return 1;
    }

    if(argc == 2)
        output_name = argv[1];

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
    client_len = sizeof(client_addr);

    n = recvfrom(sockfd, buffer, sizeof(buffer), 0,
                 (struct sockaddr *)&client_addr, &client_len);

    if(n < 0)
    {
        perror("recvfrom");
        close(sockfd);
        return 1;
    }

    if(deserialize_packet(buffer, n, &header) < 0 ||
       (header.offset_flags & 0x003F) != TCP_SYN ||
       header.seq_num != INITIAL_SEQ)
    {
        printf("Invalid SYN received.\n");
        close(sockfd);
        return 1;
    }

    if(DEBUG)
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

    if(DEBUG)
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

    if(deserialize_packet(buffer, n, &header) < 0 ||
       (header.offset_flags & 0x003F) != TCP_ACK ||
       header.seq_num != INITIAL_SEQ + 1 ||
       header.ack_num != INITIAL_ACK + 1)
    {
        printf("Invalid handshake ACK received.\n");
        close(sockfd);
        return 1;
    }

    if(DEBUG)
        printf("ACK received: SEQ=%u ACK=%u\n",
           header.seq_num, header.ack_num);

    printf("Connection established.\n");

    output = fopen(output_name, "wb");

    if(output == NULL)
    {
        perror("fopen");
        close(sockfd);
        return 1;
    }

    expected_seq = INITIAL_SEQ + 1;

    while(1)
    {
        client_len = sizeof(client_addr);

        n = recvfrom(sockfd, buffer, sizeof(buffer), 0,
                     (struct sockaddr *)&client_addr, &client_len);

        if(n < 0)
        {
            perror("recvfrom");
            fclose(output);
            close(sockfd);
            return 1;
        }

        if(deserialize_packet(buffer, n, &header) < 0)
        {
            printf("Invalid packet received.\n");
            fclose(output);
            close(sockfd);
            return 1;
        }

        if((header.offset_flags & 0x003F) == TCP_FIN)
        {
            if(header.seq_num != expected_seq)
            {
                printf("Unexpected FIN sequence number.\n");
                fclose(output);
                close(sockfd);
                return 1;
            }

            if(DEBUG)
                printf("FIN received: SEQ=%u\n", header.seq_num);
            break;
        }

        if((header.offset_flags & 0x003F) != 0)
        {
            printf("Unexpected packet flags.\n");
            fclose(output);
            close(sockfd);
            return 1;
        }

        if((size_t)n < HEADER_SIZE)
        {
            printf("Invalid data packet length.\n");
            fclose(output);
            close(sockfd);
            return 1;
        }

        if(header.seq_num != expected_seq)
        {
            printf("Unexpected SEQ=%u; expected %u\n",
                   header.seq_num, expected_seq);
            fclose(output);
            close(sockfd);
            return 1;
        }

        payload_len = (size_t)n - HEADER_SIZE;

        if(payload_len == 0)
        {
            printf("Empty data packet received.\n");
            fclose(output);
            close(sockfd);
            return 1;
        }

        if(fwrite(buffer + HEADER_SIZE, 1, payload_len,
                  output) != payload_len)
        {
            perror("fwrite");
            fclose(output);
            close(sockfd);
            return 1;
        }

        if(DEBUG)
            printf("Data received: SEQ=%u LEN=%zu\n",
                   header.seq_num, payload_len);

        expected_seq += payload_len;

        memset(&header, 0, sizeof(header));

        header.seq_num = INITIAL_ACK + 1;
        header.ack_num = expected_seq;
        header.offset_flags = (5 << 12) | TCP_ACK;

        serialize_packet(buffer, &header);

        if(sendto(sockfd, buffer, HEADER_SIZE, 0,
                  (struct sockaddr *)&client_addr,
                  client_len) < 0)
        {
            perror("sendto");
            fclose(output);
            close(sockfd);
            return 1;
        }
        if(DEBUG)
            printf("ACK sent: ACK=%u\n", header.ack_num);
    }

    if(fclose(output) != 0)
    {
        perror("fclose");
        close(sockfd);
        return 1;
    }

    if(DEBUG)
        printf("File saved as %s\n", output_name);

    memset(&header, 0, sizeof(header));

    header.seq_num = INITIAL_ACK + 1;
    header.ack_num = expected_seq + 1;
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
    if(DEBUG)
        printf("ACK sent: SEQ=%u ACK=%u\n",
                header.seq_num, header.ack_num);

    memset(&header, 0, sizeof(header));

    header.seq_num = INITIAL_ACK + 1;
    header.ack_num = expected_seq + 1;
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

    if(DEBUG)
        printf("FIN sent: SEQ=%u\n", header.seq_num);

    client_len = sizeof(client_addr);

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
       header.seq_num != expected_seq + 1 ||
       header.ack_num != INITIAL_ACK + 2)
    {
        printf("Invalid final ACK received.\n");
        close(sockfd);
        return 1;
    }

    if(DEBUG)
        printf("Final ACK received: SEQ=%u ACK=%u\n",
               header.seq_num, header.ack_num);

    printf("Connection closed.\n");

    close(sockfd);
    return 0;
}