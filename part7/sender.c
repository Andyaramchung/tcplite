#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <poll.h>
#include <time.h>
#include <errno.h>

#include "common.h"

#define GBN_TIMEOUT_MS 1500
#define NS_PER_MS 1000000L

static void add_ms(struct timespec *time, long ms)
{
    time->tv_sec += ms / 1000;
    time->tv_nsec += (ms % 1000) * NS_PER_MS;

    if(time->tv_nsec >= 1000000000L)
    {
        time->tv_sec++;
        time->tv_nsec -= 1000000000L;
    }
}

static int time_remaining_ms(const struct timespec *deadline)
{
    struct timespec now;
    long long ns;

    if(clock_gettime(CLOCK_MONOTONIC, &now) < 0)
        return -1;

    ns = ((long long)deadline->tv_sec - now.tv_sec) * 1000000000LL;
    ns += deadline->tv_nsec - now.tv_nsec;

    if(ns <= 0)
        return 0;

    return (int)((ns + NS_PER_MS - 1) / NS_PER_MS);
}

static int send_handshake_ack(int sockfd,
                              const struct sockaddr_in *server_addr)
{
    uint8_t buffer[HEADER_SIZE];
    tcp_header_t header;

    memset(&header, 0, sizeof(header));
    header.seq_num = INITIAL_SEQ + 1;
    header.ack_num = INITIAL_ACK + 1;
    header.offset_flags = (5 << 12) | TCP_ACK;
    serialize_packet(buffer, &header);

    if(sendto(sockfd, buffer, HEADER_SIZE, 0,
              (const struct sockaddr *)server_addr,
              sizeof(*server_addr)) < 0)
    {
        perror("sendto");
        return -1;
    }

    return 0;
}

static int send_fin_packet(int sockfd,
                           const struct sockaddr_in *server_addr,
                           uint32_t seq_num)
{
    uint8_t buffer[HEADER_SIZE];
    tcp_header_t header;

    memset(&header, 0, sizeof(header));
    header.seq_num = seq_num;
    header.ack_num = INITIAL_ACK + 1;
    header.offset_flags = (5 << 12) | TCP_FIN;
    serialize_packet(buffer, &header);

    if(sendto(sockfd, buffer, HEADER_SIZE, 0,
              (const struct sockaddr *)server_addr,
              sizeof(*server_addr)) < 0)
    {
        perror("sendto");
        return -1;
    }

    if(DEBUG)
        printf("FIN sent: SEQ=%u\n", header.seq_num);

    return 0;
}

static int is_duplicate_syn_ack(const tcp_header_t *header)
{
    return (header->offset_flags & 0x003F) == (TCP_SYN | TCP_ACK) &&
           header->seq_num == INITIAL_ACK &&
           header->ack_num == INITIAL_SEQ + 1;
}

static int is_handshake_confirmation(const tcp_header_t *header)
{
    return (header->offset_flags & 0x003F) == TCP_ACK &&
           header->seq_num == INITIAL_ACK + 1 &&
           header->ack_num == INITIAL_SEQ + 1;
}

static int send_data_packet(
    int sockfd,
    const struct sockaddr_in *server_addr,
    const uint8_t *file_data,
    size_t offset,
    size_t length,
    uint32_t data_start)
{
    uint8_t buffer[BUFFER_SIZE];
    tcp_header_t header;

    memset(&header, 0, sizeof(header));

    header.seq_num = data_start + (uint32_t)offset;
    header.ack_num = INITIAL_ACK + 1;
    header.offset_flags = (5 << 12);

    memcpy(buffer + HEADER_SIZE, file_data + offset, length);
    serialize_packet(buffer, &header);

    if(sendto(sockfd, buffer, HEADER_SIZE + length, 0,
              (const struct sockaddr *)server_addr,
              sizeof(*server_addr)) < 0)
    {
        perror("sendto");
        return -1;
    }

    if(DEBUG)
        printf("Data sent: SEQ=%u LEN=%zu\n",
               header.seq_num, length);

    return 0;
}

static int retransmit_window(
    int sockfd,
    const struct sockaddr_in *server_addr,
    const uint8_t *file_data,
    size_t base_offset,
    size_t next_offset,
    uint32_t data_start,
    size_t file_size)
{
    size_t offset;
    size_t length;

    printf("Timeout: retransmitting outstanding data\n");

    for(offset = base_offset; offset < next_offset; offset += length)
    {
        length = file_size - offset;

        if(length > MSS)
            length = MSS;

        if(send_data_packet(sockfd, server_addr, file_data,
                           offset, length, data_start) < 0)
            return -1;
    }

    return 0;
}

int main(int argc, char *argv[])
{
    int sockfd = -1;
    FILE *input = NULL;
    int status = 1;
    struct sockaddr_in server_addr;
    uint8_t buffer[BUFFER_SIZE];
    tcp_header_t header;
    ssize_t n;
    uint32_t seq_num;
    struct timeval timeout = {10, 0};
    struct timeval handshake_timeout = {1, 0};
    uint8_t *file_data = NULL;
    long file_len;
    size_t file_size;
    size_t base_offset;
    size_t next_offset;
    size_t chunk_len;
    uint32_t data_start;
    uint32_t ack_num;
    struct pollfd pfd;
    struct timespec deadline;
    int poll_result;
    int remaining_ms;
    int server_fin_received = 0;

    if(argc != 3)
    {
        fprintf(stderr, "Usage: %s <destination_ip> <input_file>\n",
                argv[0]);
        goto cleanup;
    }

    input = fopen(argv[2], "rb");

    if(input == NULL)
    {
        perror("fopen");
        goto cleanup;
    }

    sockfd = socket(AF_INET, SOCK_DGRAM, 0);

    if(sockfd < 0)
    {
        perror("socket");
        goto cleanup;
    }

    if(setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO,
                  &handshake_timeout, sizeof(handshake_timeout)) < 0)
    {
        perror("setsockopt");
        goto cleanup;
    }

    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(PORT);

    if(inet_pton(AF_INET, argv[1], &server_addr.sin_addr) != 1)
    {
        fprintf(stderr, "Invalid destination IP address.\n");
        goto cleanup;
    }

    memset(&header, 0, sizeof(header));
    header.seq_num = INITIAL_SEQ;
    header.offset_flags = (5 << 12) | TCP_SYN;
    serialize_packet(buffer, &header);

    for(;;)
    {
        if(sendto(sockfd, buffer, HEADER_SIZE, 0,
                  (struct sockaddr *)&server_addr,
                  sizeof(server_addr)) < 0)
        {
            perror("sendto");
            goto cleanup;
        }

        if(DEBUG)
            printf("SYN sent: SEQ=%u\n", header.seq_num);

        for(;;)
        {
            n = recvfrom(sockfd, buffer, sizeof(buffer), 0, NULL, NULL);

            if(n < 0)
            {
                if(errno == EINTR)
                    continue;

                if(errno == EAGAIN || errno == EWOULDBLOCK)
                    break;

                perror("recvfrom");
                goto cleanup;
            }

            if(deserialize_packet(buffer, n, &header) == 0 &&
               (header.offset_flags & 0x003F) == (TCP_SYN | TCP_ACK) &&
               header.seq_num == INITIAL_ACK &&
               header.ack_num == INITIAL_SEQ + 1)
                goto syn_ack_received;

            if(DEBUG)
                printf("Ignoring invalid SYN-ACK packet.\n");
        }
    }

syn_ack_received:
    if(send_handshake_ack(sockfd, &server_addr) < 0)
        goto cleanup;

    if(DEBUG)
        printf("ACK sent: SEQ=%u ACK=%u\n",
               INITIAL_SEQ + 1, INITIAL_ACK + 1);

    for(;;)
    {
        n = recvfrom(sockfd, buffer, sizeof(buffer), 0, NULL, NULL);

        if(n < 0)
        {
            if(errno == EINTR)
                continue;

            if(errno == EAGAIN || errno == EWOULDBLOCK)
            {
                if(send_handshake_ack(sockfd, &server_addr) < 0)
                    goto cleanup;

                continue;
            }

            perror("recvfrom");
            goto cleanup;
        }

        if(deserialize_packet(buffer, n, &header) < 0)
            continue;

        if(is_duplicate_syn_ack(&header))
        {
            if(send_handshake_ack(sockfd, &server_addr) < 0)
                goto cleanup;

            continue;
        }

        if(is_handshake_confirmation(&header))
            break;

        if(DEBUG)
            printf("Ignoring invalid handshake confirmation.\n");
    }

    printf("Connection established.\n");

    if(setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO,
                  &timeout, sizeof(timeout)) < 0)
    {
        perror("setsockopt");
        goto cleanup;
    }

    if(fseek(input, 0, SEEK_END) != 0)
    {
        perror("fseek");
        goto cleanup;
    }

    file_len = ftell(input);

    if(file_len < 0)
    {
        perror("ftell");
        goto cleanup;
    }

    file_size = (size_t)file_len;
    rewind(input);

    file_data = malloc(file_size == 0 ? 1 : file_size);

    if(file_data == NULL)
    {
        perror("malloc");
        goto cleanup;
    }

    if(fread(file_data, 1, file_size, input) != file_size)
    {
        perror("fread");
        goto cleanup;
    }

    fclose(input);
    input = NULL;

    if(DEBUG)
        printf("File size: %zu bytes\n", file_size);

    data_start = INITIAL_SEQ + 1;
    base_offset = 0;
    next_offset = 0;
    pfd.fd = sockfd;
    pfd.events = POLLIN;
    pfd.revents = 0;

    while(base_offset < file_size)
    {
        while(next_offset < file_size &&
              next_offset < base_offset + WINDOW_BYTES)
        {
            chunk_len = file_size - next_offset;

            if(chunk_len > MSS)
                chunk_len = MSS;

            if(send_data_packet(sockfd, &server_addr, file_data,
                               next_offset, chunk_len,
                               data_start) < 0)
                goto cleanup;

            next_offset += chunk_len;

            if(base_offset == next_offset - chunk_len)
            {
                if(clock_gettime(CLOCK_MONOTONIC, &deadline) < 0)
                {
                    perror("clock_gettime");
                    goto cleanup;
                }

                add_ms(&deadline, GBN_TIMEOUT_MS);
            }
        }

        remaining_ms = time_remaining_ms(&deadline);

        if(remaining_ms < 0)
        {
            perror("clock_gettime");
            goto cleanup;
        }

        poll_result = poll(&pfd, 1, remaining_ms);

        if(poll_result < 0)
        {
            if(errno == EINTR)
                continue;

            perror("poll");
            goto cleanup;
        }

        if(poll_result == 0)
        {
            if(retransmit_window(sockfd, &server_addr, file_data,
                                 base_offset, next_offset,
                                 data_start, file_size) < 0)
                goto cleanup;

            if(clock_gettime(CLOCK_MONOTONIC, &deadline) < 0)
            {
                perror("clock_gettime");
                goto cleanup;
            }

            add_ms(&deadline, GBN_TIMEOUT_MS);
            continue;
        }

        n = recvfrom(sockfd, buffer, sizeof(buffer), 0, NULL, NULL);

        if(n < 0)
        {
            if(errno == EINTR)
                continue;

            perror("recvfrom");
            goto cleanup;
        }

        if(deserialize_packet(buffer, n, &header) < 0)
        {
            if(DEBUG)
                printf("Ignoring invalid ACK packet.\n");

            continue;
        }

        if(is_duplicate_syn_ack(&header))
        {
            if(send_handshake_ack(sockfd, &server_addr) < 0)
                goto cleanup;

            continue;
        }

        if((header.offset_flags & 0x003F) != TCP_ACK)
        {
            if(DEBUG)
                printf("Ignoring invalid ACK packet.\n");

            continue;
        }

        ack_num = header.ack_num;

        if(ack_num <= data_start + base_offset)
        {
            if(DEBUG)
                printf("Duplicate ACK ignored: ACK=%u\n", ack_num);

            continue;
        }

        if(ack_num > data_start + next_offset)
        {
            if(DEBUG)
                printf("ACK beyond sent data ignored: %u\n", ack_num);

            continue;
        }

        base_offset = (size_t)(ack_num - data_start);

        if(DEBUG)
            printf("ACK received: ACK=%u, window base=%zu\n",
                   ack_num, base_offset);

        if(base_offset < next_offset)
        {
            if(clock_gettime(CLOCK_MONOTONIC, &deadline) < 0)
            {
                perror("clock_gettime");
                goto cleanup;
            }

            add_ms(&deadline, GBN_TIMEOUT_MS);
        }
    }

    seq_num = data_start + (uint32_t)file_size;
    free(file_data);
    file_data = NULL;

    if(setsockopt(sockfd, SOL_SOCKET, SO_RCVTIMEO,
                  &handshake_timeout, sizeof(handshake_timeout)) < 0)
    {
        perror("setsockopt");
        goto cleanup;
    }

    if(send_fin_packet(sockfd, &server_addr, seq_num) < 0)
        goto cleanup;

    for(;;)
    {
        n = recvfrom(sockfd, buffer, sizeof(buffer), 0, NULL, NULL);

        if(n < 0)
        {
            if(errno == EINTR)
                continue;

            if(errno == EAGAIN || errno == EWOULDBLOCK)
            {
                if(send_fin_packet(sockfd, &server_addr, seq_num) < 0)
                    goto cleanup;

                continue;
            }

            perror("recvfrom");
            goto cleanup;
        }

        if(deserialize_packet(buffer, n, &header) == 0 &&
           is_duplicate_syn_ack(&header))
        {
            if(send_handshake_ack(sockfd, &server_addr) < 0)
                goto cleanup;

            continue;
        }

        if(deserialize_packet(buffer, n, &header) == 0 &&
           is_handshake_confirmation(&header))
            continue;

        if(deserialize_packet(buffer, n, &header) < 0)
        {
            printf("Invalid ACK packet received.\n");
            goto cleanup;
        }

        if((header.offset_flags & 0x003F) == TCP_FIN &&
           header.seq_num == INITIAL_ACK + 1 &&
           header.ack_num == seq_num + 1)
        {
            server_fin_received = 1;
            break;
        }

        if((header.offset_flags & 0x003F) == TCP_ACK &&
           header.ack_num <= seq_num)
        {
            if(DEBUG)
                printf("Stale data ACK ignored: ACK=%u\n",
                       header.ack_num);

            continue;
        }

        if((header.offset_flags & 0x003F) != TCP_ACK ||
           header.seq_num != INITIAL_ACK + 1 ||
           header.ack_num != seq_num + 1)
        {
            printf("Invalid ACK received.\n");
            goto cleanup;
        }

        break;
    }

    while(!server_fin_received)
    {
        n = recvfrom(sockfd, buffer, sizeof(buffer), 0, NULL, NULL);

        if(n < 0)
        {
            if(errno == EINTR)
                continue;

            if(errno == EAGAIN || errno == EWOULDBLOCK)
            {
                if(send_fin_packet(sockfd, &server_addr, seq_num) < 0)
                    goto cleanup;

                continue;
            }

            perror("recvfrom");
            goto cleanup;
        }

        if(deserialize_packet(buffer, n, &header) == 0 &&
           is_duplicate_syn_ack(&header))
        {
            if(send_handshake_ack(sockfd, &server_addr) < 0)
                goto cleanup;

            continue;
        }

        if(deserialize_packet(buffer, n, &header) == 0 &&
           is_handshake_confirmation(&header))
            continue;

        if(deserialize_packet(buffer, n, &header) == 0 &&
           (header.offset_flags & 0x003F) == TCP_ACK &&
           header.ack_num == seq_num + 1)
        {
            if(DEBUG)
                printf("Duplicate FIN ACK ignored.\n");
            continue;
        }

        if(deserialize_packet(buffer, n, &header) == 0 &&
           (header.offset_flags & 0x003F) == TCP_ACK &&
           header.ack_num <= seq_num)
            continue;

        if(deserialize_packet(buffer, n, &header) < 0 ||
           (header.offset_flags & 0x003F) != TCP_FIN ||
           header.seq_num != INITIAL_ACK + 1)
        {
            printf("Invalid FIN received.\n");
            goto cleanup;
        }

        break;
    }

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
        goto cleanup;
    }

    printf("Connection closed.\n");
    status = 0;

cleanup:
    free(file_data);

    if(input != NULL)
        fclose(input);

    if(sockfd >= 0)
        close(sockfd);

    return status;
}
