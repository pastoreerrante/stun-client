#ifndef	__common_h
#define	__common_h 	// prevent accidental double inclusion

#include <stdio.h>	// standard I/O functions
#include <string.h>     // Commonly used string-handling functions,
			// plus memset()
#include <sys/types.h>	// type definitions used by many programs
#include <stdlib.h>     // prototypes of commonly used library functions,
                        // plus EXIT_SUCCESS and EXIT_FAILURE constants
#include <netinet/in.h> // sockaddr_in struct
#include <sys/socket.h> // basic socket definitions

// error functions prototypes

void	err_sys(const char *, ...);
void	err_quit(const char *, ...);

// defined in wraplib.c
const char *	Inet_ntop(int, const void *, char *, size_t);
void		Inet_pton(int, const char *, void *);

// socket wrapper function prototypes. 
// Increase readability hiding errors checks.
// defined in wrapsock.c

int	 Socket(int, int, int);

#endif //
