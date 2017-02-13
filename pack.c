#include "common.h"

uint8_t *
pack_uint32(uint8_t* buffer, uint32_t value) {
  // Write big-endian uint32_t value into buffer
  // Endianness only matters for layout of data in memory. As soon as data is
  // loaded by the processor to be operated on, endianness is completely
  // irrelevent. Shifts, bitwise operations, and so on perform as you would
  // expect (data logically laid out as low-order bit to high) regardless of
  // endianness.
  buffer[0] = value >> 24;
  buffer[1] = value >> 16;
  buffer[2] = value >> 8;
  buffer[3] = value;

  return buffer + 4;
}

uint8_t * 
pack_uint16(uint8_t* buffer, uint16_t value) {

  buffer[0] = value >> 8;
  buffer[1] = value;

  return buffer + 2;
}

uint8_t * 
pack_uint8(uint8_t* buffer, uint8_t value) {

  buffer[0] = value;

  return buffer + 1;
}
