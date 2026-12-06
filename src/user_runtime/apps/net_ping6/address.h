#ifndef ELARA_PING6_ADDRESS_H
#define ELARA_PING6_ADDRESS_H
/* A literal parser does not authorize a route or promise reachability. */
int el_ping6_address(const char *text,unsigned char address[16]);
void el_ping6_format(const unsigned char address[16],char text[40]);
#endif
