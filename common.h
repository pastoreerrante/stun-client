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

#endif
