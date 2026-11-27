#define _POSIX_C_SOURCE 200809L
#define _DEFAULT_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <pthread.h>
#include <time.h>
#include <errno.h>

#include "common.h"

#define SERVER_IP "10.0.0.2"


#define TIMER_DELAY_NS 500000000L

typedef struct timer_entry
{
    struct timespec deadline;
    uint32_t seq_num;
    struct timer_entry *next;
} timer_entry_t;

static timer_entry_t *timer_head = NULL;
static timer_entry_t *timer_tail = NULL;
static pthread_mutex_t timer_mutex = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t timer_cond;
static pthread_cond_t timer_drained;
static size_t pending_timers = 0;
static pthread_t timer_thread;
static int timer_started = 0;
static int timer_stop = 0;
static int timer_cond_ready = 0;
static int timer_drained_ready = 0;

static void add_ns(struct timespec *time, long ns)
{
    time->tv_nsec += ns;

    if(time->tv_nsec >= 1000000000L)
    {
        time->tv_sec++;
        time->tv_nsec -= 1000000000L;
    }
}

static void *timer_worker(void *arg)
{
    char message[64];
    timer_entry_t *entry;
    int result;
    int length;

    (void)arg;

    pthread_mutex_lock(&timer_mutex);

    while(!timer_stop)
    {
        while(timer_head == NULL && !timer_stop)
            pthread_cond_wait(&timer_cond, &timer_mutex);

        if(timer_stop)
            break;

        result = pthread_cond_timedwait(
            &timer_cond,
            &timer_mutex,
            &timer_head->deadline);

        if(result != ETIMEDOUT)
            continue;

        entry = timer_head;
        timer_head = entry->next;

        if(timer_head == NULL)
            timer_tail = NULL;

        pthread_mutex_unlock(&timer_mutex);

        length = snprintf(message, sizeof(message),
                          "Timer expired: SEQ=%u\n", entry->seq_num);

        if(length > 0)
            write(STDOUT_FILENO, message, (size_t)length);

        free(entry);

        pthread_mutex_lock(&timer_mutex);
        pending_timers--;

        if(pending_timers == 0)
            pthread_cond_broadcast(&timer_drained);
    }

    while(timer_head != NULL)
    {
        entry = timer_head;
        timer_head = entry->next;
        free(entry);
    }

    timer_tail = NULL;
    pending_timers = 0;
    pthread_cond_broadcast(&timer_drained);

    pthread_mutex_unlock(&timer_mutex);

    return NULL;
}

static int timer_init(void)
{
    pthread_condattr_t attr;
    int result;

    result = pthread_condattr_init(&attr);

    if(result != 0)
        return -1;

    result = pthread_condattr_setclock(&attr, CLOCK_MONOTONIC);

    if(result != 0)
    {
        pthread_condattr_destroy(&attr);
        return -1;
    }

    result = pthread_cond_init(&timer_cond, &attr);

    if(result != 0)
    {
        pthread_condattr_destroy(&attr);
        return -1;
    }

    timer_cond_ready = 1;

    result = pthread_cond_init(&timer_drained, &attr);
    pthread_condattr_destroy(&attr);

    if(result != 0)
    {
        pthread_cond_destroy(&timer_cond);
        timer_cond_ready = 0;
        return -1;
    }

    timer_drained_ready = 1;

    result = pthread_create(&timer_thread, NULL, timer_worker, NULL);

    if(result != 0)
    {
        pthread_cond_destroy(&timer_drained);
        pthread_cond_destroy(&timer_cond);
        timer_drained_ready = 0;
        timer_cond_ready = 0;
        return -1;
    }

    timer_started = 1;

    return 0;
}

static int record_packet(uint32_t seq_num)
{
    timer_entry_t *entry;

    entry = malloc(sizeof(*entry));

    if(entry == NULL)
        return -1;

    if(clock_gettime(CLOCK_MONOTONIC, &entry->deadline) < 0)
    {
        free(entry);
        return -1;
    }

    add_ns(&entry->deadline, TIMER_DELAY_NS);
    entry->seq_num = seq_num;
    entry->next = NULL;

    pthread_mutex_lock(&timer_mutex);

    if(timer_stop)
    {
        pthread_mutex_unlock(&timer_mutex);
        free(entry);
        return -1;
    }

    if(timer_tail == NULL)
    {
        timer_head = entry;
        timer_tail = entry;
    }
    else
    {
        timer_tail->next = entry;
        timer_tail = entry;
    }

    pending_timers++;
    pthread_cond_signal(&timer_cond);
    pthread_mutex_unlock(&timer_mutex);

    return 0;
}

static void timer_wait_all(void)
{
    pthread_mutex_lock(&timer_mutex);

    while(pending_timers > 0)
        pthread_cond_wait(&timer_drained, &timer_mutex);

    pthread_mutex_unlock(&timer_mutex);
}

static void timer_shutdown(void)
{
    if(timer_started)
    {
        pthread_mutex_lock(&timer_mutex);
        timer_stop = 1;
        pthread_cond_signal(&timer_cond);
        pthread_mutex_unlock(&timer_mutex);

        pthread_join(timer_thread, NULL);
        timer_started = 0;
    }

    if(timer_drained_ready)
    {
        pthread_cond_destroy(&timer_drained);
        timer_drained_ready = 0;
    }

    if(timer_cond_ready)
    {
        pthread_cond_destroy(&timer_cond);
        timer_cond_ready = 0;
    }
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
    uint8_t *file_data = NULL;
    long file_len;
    size_t file_size;
    size_t base_offset;
    size_t next_offset;
    size_t chunk_len;
    uint32_t data_start;
    uint32_t ack_num;

    if(argc != 2)
    {
        fprintf(stderr, "Usage: %s <input_file>\n", argv[0]);
        goto cleanup;
    }

    input = fopen(argv[1], "rb");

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
                  &timeout, sizeof(timeout)) < 0)
    {
        perror("setsockopt");
        goto cleanup;
    }

    memset(&server_addr, 0, sizeof(server_addr));

    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(PORT);

    if(inet_pton(AF_INET, SERVER_IP, &server_addr.sin_addr) <= 0)
    {
        perror("inet_pton");
        goto cleanup;
    }

    memset(&header, 0, sizeof(header));

    header.seq_num = INITIAL_SEQ;
    header.offset_flags = (5 << 12) | TCP_SYN;

    serialize_packet(buffer, &header);

    if(timer_init() < 0)
    {
        fprintf(stderr, "Failed to initialize timer.\n");
        goto cleanup;
    }

    if(sendto(sockfd, buffer, HEADER_SIZE, 0,
              (struct sockaddr *)&server_addr,
              sizeof(server_addr)) < 0)
    {
        perror("sendto");
        goto cleanup;
    }

    if(record_packet(header.seq_num) < 0)
    {
        fprintf(stderr, "Failed to record packet timer.\n");
        goto cleanup;
    }

    if(DEBUG)
        printf("SYN sent: SEQ=%u\n", header.seq_num);

    n = recvfrom(sockfd, buffer, sizeof(buffer), 0, NULL, NULL);

    if(n < 0)
    {
        perror("recvfrom");
        goto cleanup;
    }

    if(deserialize_packet(buffer, n, &header) < 0 ||
       (header.offset_flags & 0x003F) != (TCP_SYN | TCP_ACK) ||
       header.ack_num != INITIAL_SEQ + 1)
    {
        printf("Invalid SYN-ACK received.\n");
        goto cleanup;
    }

    if(DEBUG)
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
        goto cleanup;
    }

    if(record_packet(header.seq_num) < 0)
    {
        fprintf(stderr, "Failed to record packet timer.\n");
        goto cleanup;
    }

    if(DEBUG)
        printf("ACK sent: SEQ=%u ACK=%u\n",
               header.seq_num, header.ack_num);

    printf("Connection established.\n");

    seq_num = INITIAL_SEQ + 1;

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

    while(base_offset < file_size)
    {
        while(next_offset < file_size &&
              next_offset < base_offset + WINDOW_BYTES)
        {
            chunk_len = file_size - next_offset;

            if(chunk_len > MSS)
                chunk_len = MSS;

            memset(&header, 0, sizeof(header));

            header.seq_num = data_start + next_offset;
            header.ack_num = INITIAL_ACK + 1;
            header.offset_flags = (5 << 12);

            memcpy(buffer + HEADER_SIZE,
                   file_data + next_offset, chunk_len);

            serialize_packet(buffer, &header);

            if(sendto(sockfd, buffer, HEADER_SIZE + chunk_len, 0,
                     (struct sockaddr *)&server_addr,
                     sizeof(server_addr)) < 0)
            {
                perror("sendto");
                                goto cleanup;
            }

            if(record_packet(header.seq_num) < 0)
            {
                fprintf(stderr, "Failed to record packet timer.\n");
                                goto cleanup;
            }

            if(DEBUG)
                printf("Data sent: SEQ=%u LEN=%zu\n",
                       header.seq_num, chunk_len);

            next_offset += chunk_len;
        }

        n = recvfrom(sockfd, buffer, sizeof(buffer), 0, NULL, NULL);

        if(n < 0)
        {
            perror("recvfrom");
                    goto cleanup;
        }

        if(deserialize_packet(buffer, n, &header) < 0 ||
           (header.offset_flags & 0x003F) != TCP_ACK)
        {
            printf("Invalid ACK received.\n");
                    goto cleanup;
        }

        ack_num = header.ack_num;

        if(ack_num <= data_start + base_offset)
            continue;

        if(ack_num > data_start + next_offset)
        {
            printf("ACK beyond sent data: %u\n", ack_num);
                    goto cleanup;
        }

        base_offset = ack_num - data_start;

        if(DEBUG)
            printf("ACK received: ACK=%u, window base=%zu\n",
                   ack_num, base_offset);
    }

    seq_num = data_start + file_size;

    free(file_data);
    file_data = NULL;

    if(DEBUG)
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
        goto cleanup;
    }

    if(record_packet(header.seq_num) < 0)
    {
        goto cleanup;
    }

    if(DEBUG)
        printf("FIN sent: SEQ=%u\n", header.seq_num);

    n = recvfrom(sockfd, buffer, sizeof(buffer), 0, NULL, NULL);

    if(n < 0)
    {
        perror("recvfrom");
        goto cleanup;
    }

    if(deserialize_packet(buffer, n, &header) < 0 ||
       (header.offset_flags & 0x003F) != TCP_ACK ||
       header.ack_num != seq_num + 1)
    {
        printf("Invalid ACK received.\n");
        goto cleanup;
    }

    if(DEBUG)
        printf("ACK received: SEQ=%u ACK=%u\n",
               header.seq_num, header.ack_num);

    n = recvfrom(sockfd, buffer, sizeof(buffer), 0, NULL, NULL);

    if(n < 0)
    {
        perror("recvfrom");
        goto cleanup;
    }

    if(deserialize_packet(buffer, n, &header) < 0 ||
       (header.offset_flags & 0x003F) != TCP_FIN ||
       header.seq_num != INITIAL_ACK + 1)
    {
        printf("Invalid FIN received.\n");
        goto cleanup;
    }

    if(DEBUG)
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
        goto cleanup;
    }

    if(record_packet(header.seq_num) < 0)
    {
        goto cleanup;
    }

    if(DEBUG)
        printf("Final ACK sent: SEQ=%u ACK=%u\n",
               header.seq_num, header.ack_num);

    printf("Connection closed.\n");

    timer_wait_all();
    status = 0;

cleanup:
    timer_shutdown();
    free(file_data);

    if(input != NULL)
        fclose(input);

    if(sockfd >= 0)
        close(sockfd);

    return status;
}