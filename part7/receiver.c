#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <errno.h>

#include "common.h"


static ssize_t receive_packet(int sockfd, uint8_t *buffer,
                              size_t buffer_size,
                              struct sockaddr *addr,
                              socklen_t *addrlen)
{
    ssize_t n;

    while(1)
    {
        n = recvfrom(sockfd, buffer, buffer_size, 0, addr, addrlen);

        if(n >= 0)
            return n;

        if(errno == EAGAIN || errno == EWOULDBLOCK ||
           errno == EINTR)
        {
            continue;
        }

        perror("recvfrom");
        return -1;
    }
}

static int send_syn_ack(int sockfd,
                        const struct sockaddr_in *client_addr,
                        socklen_t client_len)
{
    uint8_t buffer[HEADER_SIZE];
    tcp_header_t header;

    memset(&header, 0, sizeof(header));
    header.seq_num = INITIAL_ACK;
    header.ack_num = INITIAL_SEQ + 1;
    header.offset_flags = (5 << 12) | TCP_SYN | TCP_ACK;

    serialize_packet(buffer, &header);

    if(sendto(sockfd, buffer, HEADER_SIZE, 0,
              (const struct sockaddr *)client_addr,
              client_len) < 0)
    {
        perror("sendto");
        return -1;
    }

    if(DEBUG)
        printf("SYN-ACK sent: SEQ=%u ACK=%u\n",
               header.seq_num, header.ack_num);

    return 0;
}

static int send_handshake_confirmation(
    int sockfd,
    const struct sockaddr_in *client_addr,
    socklen_t client_len)
{
    uint8_t buffer[HEADER_SIZE];
    tcp_header_t header;

    memset(&header, 0, sizeof(header));
    header.seq_num = INITIAL_ACK + 1;
    header.ack_num = INITIAL_SEQ + 1;
    header.offset_flags = (5 << 12) | TCP_ACK;

    serialize_packet(buffer, &header);

    if(sendto(sockfd, buffer, HEADER_SIZE, 0,
              (const struct sockaddr *)client_addr,
              client_len) < 0)
    {
        perror("sendto");
        return -1;
    }

    return 0;
}

static int send_close_response(int sockfd,
                               const struct sockaddr_in *client_addr,
                               socklen_t client_len,
                               uint32_t expected_seq)
{
    uint8_t buffer[HEADER_SIZE];
    tcp_header_t header;

    memset(&header, 0, sizeof(header));
    header.seq_num = INITIAL_ACK + 1;
    header.ack_num = expected_seq + 1;
    header.offset_flags = (5 << 12) | TCP_ACK;
    serialize_packet(buffer, &header);

    if(sendto(sockfd, buffer, HEADER_SIZE, 0,
              (const struct sockaddr *)client_addr,
              client_len) < 0)
    {
        perror("sendto");
        return -1;
    }

    if(DEBUG)
        printf("ACK sent: SEQ=%u ACK=%u\n",
               header.seq_num, header.ack_num);

    header.offset_flags = (5 << 12) | TCP_FIN;
    serialize_packet(buffer, &header);

    if(sendto(sockfd, buffer, HEADER_SIZE, 0,
              (const struct sockaddr *)client_addr,
              client_len) < 0)
    {
        perror("sendto");
        return -1;
    }

    if(DEBUG)
        printf("FIN sent: SEQ=%u\n", header.seq_num);

    return 0;
}

int main(int argc, char *argv[])
{
    int sockfd;
    FILE *output;
    struct sockaddr_in server_addr;
    struct sockaddr_in client_addr;
    struct sockaddr_in packet_addr;
    uint8_t buffer[BUFFER_SIZE];
    tcp_header_t header;
    socklen_t client_len;
    ssize_t n;
    size_t payload_len;
    uint32_t expected_seq;
    socklen_t packet_len;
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

    if(setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO,
                  &timeout, sizeof(timeout)) < 0)
    {
        perror("setsockopt");
        close(sockfd);
        return 1;
    }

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

    n = receive_packet(sockfd, buffer, sizeof(buffer),
                      (struct sockaddr *)&client_addr,
                      &client_len);

    if(n < 0)
    {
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

    if(send_syn_ack(sockfd, &client_addr, client_len) < 0)
    {
        close(sockfd);
        return 1;
    }

    for(;;)
    {
        packet_len = sizeof(packet_addr);
        n = recvfrom(sockfd, buffer, sizeof(buffer), 0,
                     (struct sockaddr *)&packet_addr, &packet_len);

        if(n < 0)
        {
            if(errno == EINTR)
                continue;

            if(errno == EAGAIN || errno == EWOULDBLOCK)
            {
                if(send_syn_ack(sockfd, &client_addr, client_len) < 0)
                {
                    close(sockfd);
                    return 1;
                }

                continue;
            }

            perror("recvfrom");
            close(sockfd);
            return 1;
        }

        if(packet_addr.sin_addr.s_addr != client_addr.sin_addr.s_addr ||
           packet_addr.sin_port != client_addr.sin_port)
            continue;

        if(deserialize_packet(buffer, n, &header) < 0)
        {
            if(DEBUG)
                printf("Ignoring invalid handshake packet.\n");
            continue;
        }

        if((header.offset_flags & 0x003F) == TCP_ACK &&
           header.seq_num == INITIAL_SEQ + 1 &&
           header.ack_num == INITIAL_ACK + 1)
            break;

        if((header.offset_flags & 0x003F) == TCP_SYN &&
           header.seq_num == INITIAL_SEQ)
        {
            if(DEBUG)
                printf("Duplicate SYN received; retransmitting SYN-ACK.\n");

            if(send_syn_ack(sockfd, &client_addr, client_len) < 0)
            {
                close(sockfd);
                return 1;
            }

            continue;
        }

        if(DEBUG)
            printf("Ignoring invalid handshake packet.\n");
    }

    if(DEBUG)
        printf("ACK received: SEQ=%u ACK=%u\n",
               header.seq_num, header.ack_num);

    if(send_handshake_confirmation(sockfd, &client_addr,
                                   client_len) < 0)
    {
        close(sockfd);
        return 1;
    }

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

        n = receive_packet(sockfd, buffer, sizeof(buffer),
                           (struct sockaddr *)&client_addr,
                           &client_len);

        if(n < 0)
        {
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

        if((header.offset_flags & 0x003F) == TCP_ACK &&
           header.seq_num == INITIAL_SEQ + 1 &&
           header.ack_num == INITIAL_ACK + 1)
        {
            if(send_handshake_confirmation(sockfd, &client_addr,
                                           client_len) < 0)
            {
                fclose(output);
                close(sockfd);
                return 1;
            }

            continue;
        }

        if((header.offset_flags & 0x003F) == TCP_FIN)
        {
            if(header.seq_num != expected_seq)
            {
                if(DEBUG)
                    printf("Unexpected FIN SEQ=%u; expected %u\n",
                           header.seq_num, expected_seq);
                continue;
            }

            if(DEBUG)
                printf("FIN received: SEQ=%u\n", header.seq_num);

            break;
        }

        if((header.offset_flags & 0x003F) != 0)
        {
            if(DEBUG)
                printf("Unexpected packet flags: 0x%04x\n",
                       header.offset_flags & 0x003F);
            continue;
        }

        if((size_t)n < HEADER_SIZE)
        {
            if(DEBUG)
                printf("Invalid data packet length.\n");
            continue;
        }

        payload_len = (size_t)n - HEADER_SIZE;

        if(payload_len == 0)
        {
            if(DEBUG)
                printf("Empty data packet received.\n");
            continue;
        }

        if(header.seq_num == expected_seq)
        {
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

            expected_seq += (uint32_t)payload_len;
        }
        else if(DEBUG)
        {
            printf("Discarding SEQ=%u; expected %u\n",
                   header.seq_num, expected_seq);
        }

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

    if(send_close_response(sockfd, &client_addr,
                           client_len, expected_seq) < 0)
    {
        close(sockfd);
        return 1;
    }

    for(;;)
    {
        client_len = sizeof(client_addr);

        n = receive_packet(sockfd, buffer, sizeof(buffer),
                           (struct sockaddr *)&client_addr,
                           &client_len);

        if(n < 0)
        {
            close(sockfd);
            return 1;
        }

        if(deserialize_packet(buffer, n, &header) == 0 &&
           (header.offset_flags & 0x003F) == TCP_ACK &&
           header.seq_num == INITIAL_SEQ + 1 &&
           header.ack_num == INITIAL_ACK + 1)
        {
            if(send_handshake_confirmation(sockfd, &client_addr,
                                           client_len) < 0)
            {
                close(sockfd);
                return 1;
            }

            if(DEBUG)
                printf("Ignoring duplicate handshake ACK.\n");
            continue;
        }

        if(deserialize_packet(buffer, n, &header) == 0 &&
           (header.offset_flags & 0x003F) == TCP_FIN &&
           header.seq_num == expected_seq)
        {
            if(send_close_response(sockfd, &client_addr,
                                   client_len, expected_seq) < 0)
            {
                close(sockfd);
                return 1;
            }

            continue;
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

        break;
    }

    if(DEBUG)
        printf("Final ACK received: SEQ=%u ACK=%u\n",
               header.seq_num, header.ack_num);

    printf("Connection closed.\n");

    close(sockfd);
    return 0;
}
