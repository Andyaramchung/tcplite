
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

#include <arpa/inet.h>
#include <sys/socket.h>

#define SERVER_IP "10.0.0.2"
#define SERVER_PORT 8080
#define BUFFER_SIZE 1024

int main()
{
    int sockfd;
    struct sockaddr_in server_addr;

    char buffer[BUFFER_SIZE];

    sockfd = socket(AF_INET, SOCK_DGRAM, 0);

    if(sockfd < 0)
    {
        perror("socket");
        return 1;
    }

    memset(&server_addr, 0, sizeof(server_addr));

    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons(SERVER_PORT);

    if(inet_pton(AF_INET, SERVER_IP, &server_addr.sin_addr) <= 0)
    {
        perror("inet_pton");
        close(sockfd);
        return 1;
    }

    const char *message = "Hello from h1!";

    printf("Sending: %s\n", message);

    if(sendto(sockfd, message, strlen(message), 0,
              (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0)
    {
        perror("sendto");
        close(sockfd);
        return 1;
    }

    ssize_t n = recvfrom(sockfd, buffer, sizeof(buffer) - 1, 0,
                         NULL, NULL);

    if(n < 0)
    {
        perror("recvfrom");
        close(sockfd);
        return 1;
    }

    buffer[n] = '\0';

    printf("Received response: %s\n", buffer);

    close(sockfd);
    return 0;
}
