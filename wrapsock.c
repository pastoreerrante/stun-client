// Copyright (c) 1996 W. Richard Stevens.  All rights reserved.
//
// Permission to use or modify this software for educational or
// for commercial purposes, and without fee, is hereby granted,
// provided that the above copyright notice appears in connection
// with any and all uses, with clear indication as to any
// modifications made.  The author RESERVES the sole rights of
// reproduction, publication and distribution and hence permission
// to print this source code in any book, reference manual,
// magazine, or other type of publication, including any digital
// medium, must be granted in writing by W. Richard Stevens.
//
// The author makes no representations about the suitability of this
// software for any purpose.  It is provided "as is" without express
// or implied warranty.


// Wrappers functions around the socket(), recvfrom() and sendto() functions,
// used to hide errors checking from the caller function

// MODIFICATIONS MADE: 
// - include statement changed from "unp.h" to "common.h" 
// - comment style changed from /*...*/ to C99 style comment //


#include "common.h"

int
Socket(int family, int type, int protocol)
{
	int sockfd = socket(family, type, protocol);
	if (sockfd < 0)
		err_sys("socket error");
	return sockfd;
}

ssize_t
Recvfrom(int fd, void *ptr, size_t nbytes, int flags,
		 struct sockaddr *sa, socklen_t *salenptr)
{
	ssize_t		n;

	if ( (n = recvfrom(fd, ptr, nbytes, flags, sa, salenptr)) < 0)
		err_sys("recvfrom error");
	return(n);
}

void
Sendto(int fd, const void *ptr, size_t nbytes, int flags,
	   const struct sockaddr *sa, socklen_t salen)
{
	if (sendto(fd, ptr, nbytes, flags, sa, salen) != (ssize_t)nbytes)
		err_sys("sendto error");
}

