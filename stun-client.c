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
				printf("stun_hdr[%d] @%p = %X\n",
								i, &stun_hdr[i], stun_hdr[i]);

		Sendto(sockfd, 
						stun_hdr, sizeof(stun_hdr), 0, 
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

		printf("received stun_msg_type = %X\n", stun_msg_type); 
		printf("received stun_msg_len = %X\n", stun_msg_len); 
		printf("received stun_magic_cookie = %X\n", stun_magic_cookie); 

		// print the entire received stun pkt byte-by-byte in hex
		for (int i = 0; i < n; i++)
				printf("stun_pkt[%d] @%p = %X\n",
								i, &stun_pkt[i], stun_pkt[i]);

		// let's start the preparings to parse the stun body, 
		// i.e. all the TLV attributes
		uint16_t tlv_type; 
		uint16_t tlv_len;
		size_t type_len_size = sizeof(tlv_type) + sizeof(tlv_len);

		// we move the cursor to the first byte after the hdr and we start
		// parsing the body of the received stunk pkt 
		stun_pkt_cur = &stun_pkt[20]; 
		struct tlv_attribute* tlv_attributes = malloc(sizeof
						(struct tlv_attribute)); 
		struct tlv_attribute* tlv_attributes_bck = tlv_attributes;
		size_t tlv_attributes_len = 0;
		size_t j = 1;
		int k = 0;
		// this loop does the actual parsing
		for (int i = 0; i < stun_msg_len; i += (tlv_len + type_len_size)) { 
				stun_pkt_cur = unpack_uint16(&tlv_type, stun_pkt_cur);
				stun_pkt_cur = unpack_uint16(&tlv_len, stun_pkt_cur);
				printf("tlv_type = %X\n", tlv_type);
				printf("tlv_len  = %X\n", tlv_len);

				printf("tlv_attributes_bck = %p\n", tlv_attributes_bck);  
				tlv_attributes_bck->tlv_type  = tlv_type;
				tlv_attributes_bck->tlv_len   = tlv_len;
				tlv_attributes_bck->tlv_value = malloc(tlv_len);

				if (tlv_attributes_bck->tlv_value == NULL) {
						puts ("Error allocating memory");
						exit (1);
				}
				// here we parse the tlv value
				for(int i = 0; i < tlv_len; i++)
						stun_pkt_cur = unpack_uint8(&tlv_attributes_bck->
															     tlv_value[i], 
													stun_pkt_cur);

				j++;
				struct tlv_attribute* tmp = realloc(tlv_attributes, 
											sizeof(struct tlv_attribute) * j);
				if (tmp != NULL) {
						// realloc was successful. The old value of 
						// tlv_attributes is now rubbish. Store the result of 
						// realloc into tlv_attributes and continue.
						tlv_attributes = tmp;
						tlv_attributes_bck = tmp;
						// next loop we will store tlv_type and tlv_len in the
						// next slot allocated by realloc. 
						k++;
						tlv_attributes_bck =  tlv_attributes_bck + k; 

				}
				else {
						free(tlv_attributes); 
						puts ("Error (re)allocating memory");
						exit (1);
				}
				
				tlv_attributes_len++;
		}
		
		for (int i = 0; i < tlv_attributes_len; i++) {
				printf("tlv_attributes[%d].tlv_type = %X\n", i, tlv_attributes[i].tlv_type);
				printf("tlv_attributes[%d].tlv_len  = %X\n", i, tlv_attributes[i].tlv_len);
				for (int j = 0; j < tlv_attributes[i].tlv_len; j++) 		
						printf("tlv_attributes[%d].tlv_value[%d] = %X\n", 
							        i, j, tlv_attributes[i].tlv_value[j]); 
		}

		return 0;

}
