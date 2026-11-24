#include "common.h"

#include <string.h>
#include <arpa/inet.h>

size_t serialize_packet(uint8_t *buffer,
                        const tcp_header_t *header)
{
    uint32_t seq = htonl(header->seq_num);
    uint32_t ack = htonl(header->ack_num);

    uint16_t flags = htons(header->offset_flags);
    uint16_t window = htons(header->window);
    uint16_t checksum = htons(header->checksum);
    uint16_t urgent = htons(header->urgent_ptr);

    memcpy(buffer, &seq, 4);
    memcpy(buffer + 4, &ack, 4);
    memcpy(buffer + 8, &flags, 2);
    memcpy(buffer + 10, &window, 2);
    memcpy(buffer + 12, &checksum, 2);
    memcpy(buffer + 14, &urgent, 2);

    return HEADER_SIZE;
}

int deserialize_packet(const uint8_t *buffer,
                       size_t buffer_len,
                       tcp_header_t *header)
{
    uint32_t seq, ack;
    uint16_t flags, window, checksum, urgent;

    if(buffer_len < HEADER_SIZE)
        return -1;

    memcpy(&seq, buffer, 4);
    memcpy(&ack, buffer + 4, 4);
    memcpy(&flags, buffer + 8, 2);
    memcpy(&window, buffer + 10, 2);
    memcpy(&checksum, buffer + 12, 2);
    memcpy(&urgent, buffer + 14, 2);

    header->seq_num = ntohl(seq);
    header->ack_num = ntohl(ack);
    header->offset_flags = ntohs(flags);
    header->window = ntohs(window);
    header->checksum = ntohs(checksum);
    header->urgent_ptr = ntohs(urgent);

    return 0;
}

