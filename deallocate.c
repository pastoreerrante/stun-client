#include "common.h" 


void
deallocate_tlv_attrs (struct tlv_attr* tlv_attrs, size_t tlv_attrs_len) {
	for (int i = 0; i < tlv_attrs_len; i++) {
		deallocate_tlv_attr(&tlv_attrs[i]);
	}

}

void 
deallocate_tlv_attr (struct tlv_attr* tlv_attr) {
	free(tlv_attr->tlv_val);

}                                                
