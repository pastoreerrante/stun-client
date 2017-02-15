#include "common.h"

uint8_t*
unpack_uint32(uint32_t* value, uint8_t* buffer) {

	uint8_t* vp = (uint8_t*) value;

	*vp++ = buffer[3];
	*vp++ = buffer[2];
	*vp++ = buffer[1];
	*vp   = buffer[0];

	return buffer + 4;

}

uint8_t*
unpack_uint16(uint16_t* value, uint8_t* buffer) {

	uint8_t* vp = (uint8_t*) value;

	*vp++ = buffer[1];
	*vp   = buffer[0];

	return buffer + 2;

}

uint8_t*
unpack_uint8(uint8_t* value, uint8_t* buffer) {

	*value = buffer[0];

	return buffer + 1;

}
