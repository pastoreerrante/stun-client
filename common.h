#ifndef __common_h
#define __common_h	// prevent accidental double inclusion

#include <stdio.h>	// standard I/O functions
#include <string.h>	// Commonly used string-handling functions,
			// plus memset()
#include <sys/types.h>	// type definitions used by many programs
#include <stdlib.h>	// prototypes of commonly used library functions,
                        // plus EXIT_SUCCESS and EXIT_FAILURE constants
#include <netinet/in.h>	// sockaddr_in struct
#include <sys/socket.h>	// basic socket definitions
#include <arpa/inet.h>	// converting integers in either direction between host 
			// and network byte order, plus inet_pton() and 
			// inet_ntop()
#include <stdarg.h>	// va_list, va_start macro
#include <syslog.h>	// for syslog() and LOG_ERR
#include <errno.h>	// errno 

#include <sodium.h>	// crypto functions like randombytes_buf()

#define STUN_MSG_HDR       20
#define STUN_PORT          3478
#define MAXLINE            4096 //provisory
#define MAPPED_ADDRESS     0x0001
#define XOR_MAPPED_ADDRESS 0x0020
#define V4                 0x01
#define V6                 0x02
// Following shortens all the typecasts of pointer arguments
#define SA	struct sockaddr

// error functions prototypes, defined in error.c

void	err_sys(const char *, ...);
void	err_quit(const char *, ...);

// Wrappers function prototypes
// These wrappers increase readability by hiding errors checks from the caller
// functions.
// Following unpbook, every wrapper starts in uppercase letter. 

// defined in wraplib.c
const char *	Inet_ntop(int, const void *, char *, size_t);
void		Inet_pton(int, const char *, void *);

// defined in wrapsock.c
int	 Socket(int, int, int);
void	 Sendto(int, const void *, size_t, int, const SA *, socklen_t);
ssize_t	 Recvfrom(int, void *, size_t, int, SA *, socklen_t *);

// defined in pack.c
uint8_t* pack_uint32(uint8_t*, uint32_t);
uint8_t* pack_uint16(uint8_t*, uint16_t);
uint8_t* pack_uint8(uint8_t*, uint8_t);

// defined in unpack.c
uint8_t* unpack_uint32(uint32_t* value, uint8_t* buffer);
uint8_t* unpack_uint16(uint16_t* value, uint8_t* buffer);
uint8_t* unpack_uint8(uint8_t* value, uint8_t* buffer);

// represennts a single tlv attribute
struct tlv_attr {
	uint16_t tlv_type; 
	uint16_t tlv_len;
	uint8_t* tlv_val;
};

// defined in deallocate.c
void deallocate_tlv_attrs (struct tlv_attr* tlv_attrs, size_t tlv_attrs_len);
void deallocate_tlv_attr  (struct tlv_attr* tlv_attr);

// defined in unxor.c
uint16_t unxor_port(uint8_t* xord_port);
void 	 unxor_ipv4(uint8_t* xord_ip_addr,  uint8_t* bin_ip_addr);
void 	 unxor_ipv6(uint8_t* xord_ip_addr,  uint8_t* bin_ip_addr,
		    uint8_t* stun_trans_id, size_t trans_id_len);

#endif
