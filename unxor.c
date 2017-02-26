#include "common.h" 

uint16_t
unxor_port(uint8_t* xord_port) {

	// stun magic cookie 2 most significant bytes
	uint8_t magic_cookie_msb[] = {0x21, 0x12};
	// temporary buffer to hold the result of the xor between magic_cookie_msb
	// and the xored port (2-bytes in network byte order)
	uint8_t tmp[sizeof(magic_cookie_msb)];

	for (int i = 0; i < sizeof(magic_cookie_msb); i++)
		tmp[i] = magic_cookie_msb[i] ^ xord_port[i];

	uint16_t port;
	// since tmp is a 2-byte buffer in network byte order, we need to parse it
	// into one uint16 variable in host byte order
	unpack_uint16(&port, tmp);

	return port;

}

void
unxor_ipv4(uint8_t* xord_ip_addr, uint8_t* bin_ip_addr) {
		
	uint8_t magic_cookie_bytes[] = {0x21, 0x12, 0xA4, 0x42};
	                                                   
	for (int i = 0; i < sizeof(magic_cookie_bytes); i++)
		bin_ip_addr[i] = magic_cookie_bytes[i] ^ xord_ip_addr[i];

}

void
unxor_ipv6(uint8_t* xord_ip_addr, uint8_t* bin_ip_addr, 
		   uint8_t* stun_trans_id, size_t trans_id_len) {

	uint8_t magic_cookie_bytes[] = {0x21, 0x12, 0xA4, 0x42};
	size_t  cookie_bytes_len = sizeof(magic_cookie_bytes);

	uint8_t cookie_trans_id[cookie_bytes_len + trans_id_len];
	memcpy(cookie_trans_id, magic_cookie_bytes, cookie_bytes_len);
	memcpy(cookie_trans_id + cookie_bytes_len, stun_trans_id, trans_id_len);

	for (int i=0; i < sizeof(cookie_trans_id); i++)
			printf("cookie_trans_id[%d] = %X\n", i, cookie_trans_id[i]); 

}
