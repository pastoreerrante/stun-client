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


// Wrappers functions for inet_pton() and inet_ntop() used to hide errors
// checking from the caller function

// MODIFICATIONS MADE: 
// - include statement changed from "unp.h" to "common.h" 
// - comment style changed from /*...*/ to C99 style comment //


#include "common.h"

const char *
Inet_ntop(int family, const void *addrptr, char *strptr, size_t len)
{
	const char	*ptr;

	if (strptr == NULL)		    // check for old code
		err_quit("NULL 3rd argument to inet_ntop");
	if ( (ptr = inet_ntop(family, addrptr, strptr, len)) == NULL)
		err_sys("inet_ntop error"); // sets errno
	return(ptr);
}

void
Inet_pton(int family, const char *strptr, void *addrptr)
{
	int		n;

	if ( (n = inet_pton(family, strptr, addrptr)) < 0)
		err_sys("inet_pton error for %s", strptr);  // errno set
	else if (n == 0)
		err_quit("inet_pton error for %s", strptr); // errno not set

	// nothing to return
}

