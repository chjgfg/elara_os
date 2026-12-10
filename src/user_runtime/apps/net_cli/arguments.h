#ifndef ELARA_NET_CLI_ARGUMENTS_H
#define ELARA_NET_CLI_ARGUMENTS_H
enum el_net_command { EL_NET_COMMAND_INVALID, EL_NET_COMMAND_HOSTS, EL_NET_COMMAND_HTTP, EL_NET_COMMAND_HTTPS };
typedef struct {
    enum el_net_command command;
    int include_headers;
    int http11;
    char host[255];
    const char *path;
} el_net_arguments;
int el_net_cli_arguments(unsigned long, char **, el_net_arguments *);
#endif
