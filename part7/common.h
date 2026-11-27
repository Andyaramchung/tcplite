#ifndef COMMON_H
#define COMMON_H


#include <stdint.h>
#include <stddef.h>

#define PORT 8080

#define HEADER_SIZE 16
#define BUFFER_SIZE (HEADER_SIZE + MSS)
#define MSS 1024
#define MAX_PAYLOAD (BUFFER_SIZE - HEADER_SIZE)
#define WINDOW_SIZE 4
#define WINDOW_BYTES (WINDOW_SIZE * MSS)

#define TCP_SYN 0x02
#define TCP_ACK 0x10
#define TCP_FIN 0x01
#define TCP_SYN 0x02
#define TCP_ACK 0x10

#define INITIAL_SEQ 100
#define INITIAL_ACK 200

#define DEBUG 0

typedef struct
{
    uint32_t seq_num;
    uint32_t ack_num;
    uint16_t offset_flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent_ptr;
} tcp_header_t;

size_t serialize_packet(uint8_t *buffer,
                        const tcp_header_t *header);

int deserialize_packet(const uint8_t *buffer,
                       size_t buffer_len,
                       tcp_header_t *header);

#endif
