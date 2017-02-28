#include "common.h" 

int 
main(int argc, char* argv[]) {

	if(argc != 2)
		err_quit("usage: stun-client <IPaddress>");

	if (sodium_init() == -1)
		return 1;

	struct sockaddr_in servaddr;
	memset(&servaddr, 0, sizeof(servaddr));

	servaddr.sin_family = AF_INET;
	servaddr.sin_port = htons(STUN_PORT);
	// convert IPv4 or IPv6 server ip from text to binary form
	Inet_pton(AF_INET, argv[1], &servaddr.sin_addr);
	int sockfd = Socket(AF_INET, SOCK_DGRAM, 0);

	uint8_t stun_hdr[STUN_MSG_HDR];

	uint16_t stun_msg_type     = 0x0001;
	uint16_t stun_msg_len      = 0x0000;
	uint32_t stun_magic_cookie = 0x2112A442;

	// according to RFC5389, transaction ID MUST be uniformly and
	// randomly chosen from the interval 0 .. 2^96-1
	// Problem: 2^96-1 is way bigger than ULONG_MAX(2^64-1)
	// Solution: represent 2^96-1 with a buffer bigger than 8 bytes
	// Problem: how big the buffer should be?
	// 2^96-1 = 2^95 + 2^94 + ... + 2^0 and can be represented as a row of
	// 96 bits all set to 1.
	// 96 bits / 8 bits = 12 bytes --> we need a 12-bytes buffer to hold
	// a random value between 0 and 2^96-1
	size_t trans_id_len = 96 / 8;
	uint8_t stun_trans_id[trans_id_len];
	randombytes_buf(&stun_trans_id, trans_id_len);

	uint8_t* stun_hdr_cur = stun_hdr;

	stun_hdr_cur = pack_uint16(stun_hdr_cur, stun_msg_type);
	stun_hdr_cur = pack_uint16(stun_hdr_cur, stun_msg_len);
	stun_hdr_cur = pack_uint32(stun_hdr_cur, stun_magic_cookie);

	// we are ignoring the endianness.
	// stun_trans_id is a *random* 12-bytes buffer that we choose to use
	// as a STUN transaction-id. STUN transaction-id field is defined in
	// RFC 5389 as a number from 0 to 2^96-1.
	// Since it is random, the order in which the bytes are packed into
	// the stun_hdr buffer should not matter. 
	// stun_trans_id can be read in two ways w.r.t. endianness ("left-to-
	// right" or "right-to-left"). In any sense, it is not less random. 
	for (int i = 0; i < trans_id_len; i++)
		stun_hdr_cur = pack_uint8(stun_hdr_cur, stun_trans_id[i]);

	for (int i = 0; i < STUN_MSG_HDR; i++)
		printf("stun_hdr[%d] @%p = %#x\n", i, &stun_hdr[i], stun_hdr[i]);
						
	Sendto(sockfd, stun_hdr, sizeof(stun_hdr), 0, 
		   (SA *) &servaddr, sizeof(servaddr));
					
	uint8_t stun_pkt[1024] = {0};
	int n = Recvfrom(sockfd, stun_pkt, 1024, 0, NULL, NULL);

	// parsing the received stun hdr 
	uint8_t* stun_pkt_cur = stun_pkt;

	stun_pkt_cur = unpack_uint16(&stun_msg_type, stun_pkt_cur);
	stun_pkt_cur = unpack_uint16(&stun_msg_len, stun_pkt_cur);
	stun_pkt_cur = unpack_uint32(&stun_magic_cookie, stun_pkt_cur);

	for (int i = 0; i < trans_id_len; i++)
		stun_pkt_cur = unpack_uint8(&stun_trans_id[i], stun_pkt_cur);

	printf("received stun_msg_type = %#x\n", stun_msg_type); 
	printf("received stun_msg_len = %#x\n", stun_msg_len); 
	printf("received stun_magic_cookie = %#x\n", stun_magic_cookie); 

	// print the entire received stun pkt byte-by-byte in hex
	for (int i = 0; i < n; i++)
		printf("stun_pkt[%d] @%p = %#x\n", i, &stun_pkt[i], stun_pkt[i]);
						
	// let's start the preparings to parse the stun body, 
	// i.e. all the TLV attributes
	uint16_t tlv_type; 
	uint16_t tlv_len;
	size_t type_len_size = sizeof(tlv_type) + sizeof(tlv_len);

	// we move the cursor to the first byte ip_verter the hdr and we start
	// parsing the body of the received stunk pkt 
	stun_pkt_cur = &stun_pkt[20]; 
	// tlv_attrs is the tlv attributes array. It is dynamically allocated
	// and it will hold any tlv attribute contained in the stun reply
	struct tlv_attr* tlv_attrs = NULL;
	size_t tlv_attrs_len = 0;
	// tlv_attrs index to loop through the array
	int tlv_attr_i = 0;
	// every tlv attribute needs a new tlv_attrs array member
	// the size of the array gets reallocated at every loop, each time
	// with a size one time bigger than before, to accomadate the new node
	size_t multiplier = 1;
	// this loop does the actual parsing
	for (int i = 0; i < stun_msg_len; i += (type_len_size + tlv_len)) { 
		stun_pkt_cur = unpack_uint16(&tlv_type, stun_pkt_cur);
		stun_pkt_cur = unpack_uint16(&tlv_len, stun_pkt_cur);
		printf("tlv_type = %#x\n", tlv_type);
		printf("tlv_len  = %#x\n", tlv_len);

		struct tlv_attr* tmp = realloc(tlv_attrs, 
									   sizeof(struct tlv_attr) * multiplier++);
		if (tmp == NULL) {
			free(tlv_attrs);                                 				
			puts ("Error (re)allocating memory");
			exit (1);
		}
		else {
			// realloc was successful. The old value of 
			// tlv_attrs is now rubbish. Store the result of 
			// realloc into tlv_attrs and continue.
			tlv_attrs = tmp;
		}

		tlv_attrs[tlv_attr_i].tlv_type = tlv_type;
		tlv_attrs[tlv_attr_i].tlv_len  = tlv_len;
		tlv_attrs[tlv_attr_i].tlv_val  = malloc(tlv_len);

		if (tlv_attrs[tlv_attr_i].tlv_val == NULL) {
			puts ("Error allocating memory");
			exit (1);
		}
		// here we parse the tlv value
		for(int j = 0; j < tlv_len; j++) {
			stun_pkt_cur = unpack_uint8(&tlv_attrs[tlv_attr_i].tlv_val[j], 
										stun_pkt_cur);
		}

		tlv_attr_i++;
		tlv_attrs_len++;
	}
	
	//print the whole tlv_attrs array
	for (int i = 0; i < tlv_attrs_len; i++) {
		printf("tlv_attrs[%d].tlv_type = %#x\n", i, tlv_attrs[i].tlv_type);
		printf("tlv_attrs[%d].tlv_len  = %#x\n", i, tlv_attrs[i].tlv_len);
		for (int j = 0; j < tlv_attrs[i].tlv_len; j++) 		
			printf("tlv_attrs[%d].tlv_val[%d] = %#x\n", 
				        	   i, 		   j,    tlv_attrs[i].tlv_val[j]); 
	}

	for (int i = 0; i < tlv_attrs_len; i++) {
		uint16_t port = 0;
		uint8_t  ip_ver = 0; 
		char 	 ip_addr[INET6_ADDRSTRLEN];

		switch(tlv_attrs[i].tlv_type) {
			case MAPPED_ADDRESS:
				// get the address family (ipv4 or ipv6)
				unpack_uint8(&ip_ver, tlv_attrs[i].tlv_val + 1);
				// get the network port
				unpack_uint16(&port, tlv_attrs[i].tlv_val + 2);
				// get the ip address
				if (ip_ver == V4) { // ipv4
					Inet_ntop(AF_INET, tlv_attrs[i].tlv_val + 4, 
							  ip_addr, sizeof(ip_addr));
				}
				if (ip_ver == V6) { // ipv6
					Inet_ntop(AF_INET6, tlv_attrs[i].tlv_val + 4, 
							  ip_addr, sizeof(ip_addr));
				}

				puts("\n=== MAPPED-ADDRESS VALUES =======\n");
				printf("port = %d\n", port);
				printf("address = %s\n", ip_addr); 
				puts("\n=================================\n");

				break;

			case XOR_MAPPED_ADDRESS:
				// get the address family (ipv4 or ipv6)
				unpack_uint8(&ip_ver, tlv_attrs[i].tlv_val + 1);
				// get the network port
				port = unxor_port(tlv_attrs[i].tlv_val + 2);
				if (ip_ver == V4) { // ipv4
					uint8_t bin_ip_addr[INET_ADDRSTRLEN];
					unxor_ipv4(tlv_attrs[i].tlv_val + 4, bin_ip_addr); 
					Inet_ntop(AF_INET, &bin_ip_addr, ip_addr, sizeof(ip_addr));
				}
				if (ip_ver == V6) { // ipv6
					uint8_t bin_ip_addr[INET6_ADDRSTRLEN];
					unxor_ipv6(tlv_attrs[i].tlv_val + 4, bin_ip_addr,
							   stun_trans_id, trans_id_len); 
					Inet_ntop(AF_INET6, &bin_ip_addr, ip_addr, sizeof(ip_addr));
				}

				puts("\n=== XOR-MAPPED-ADDRESS VALUES ===\n");
				printf("port = %d\n", port);
				printf("address = %s\n", ip_addr); 
				puts("\n=================================\n");

				break;

			default:
				printf("tlv attribute with type %X not recognized.\n",
												 tlv_attrs[i].tlv_type);

		}
	}

	deallocate_tlv_attrs(tlv_attrs, tlv_attrs_len);
	free(tlv_attrs);
	
	return 0;

}
