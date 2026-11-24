#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>

#include <arpa/inet.h>
#include <sys/socket.h>

#define PORT 8080
#define BUFFER_SIZE 1024

int main()
{
    int sockfd;
    struct sockaddr_in server_addr;
    struct sockaddr_in client_addr;

    char buffer[BUFFER_SIZE];
    socklen_t client_len = sizeof(client_addr);

    sockfd = socket(AF_INET, SOCK_DGRAM, 0);

    if(sockfd < 0)
    {
        perror("socket");
        return 1;
    }

    memset(&server_addr, 0, sizeof(server_addr));

    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY;
    server_addr.sin_port = htons(PORT);

    if (bind(sockfd, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) 
    {
        perror("bind");
        close(sockfd);
        return 1;
    }

    printf("Receiver listening on UDP port %d.\n", PORT);

    while (1) 
    {
        ssize_t n = recvfrom(sockfd,buffer,sizeof(buffer) - 1,0,
                            (struct sockaddr *)&client_addr, &client_len);

        if (n < 0) 
        {
            if (errno == EINTR)
                continue;

            perror("recvfrom");
            break;
        }

        buffer[n] = '\0';

        printf("Received from %s:%d: %s\n", inet_ntoa(client_addr.sin_addr),
               ntohs(client_addr.sin_port), buffer);

        const char *response = "ACK: Message received";

        if (sendto(sockfd,response,strlen(response),0,
                   (struct sockaddr *)&client_addr,client_len) < 0) 
        {
            perror("sendto");
        }
    }

    close(sockfd);
    return 0;
}

