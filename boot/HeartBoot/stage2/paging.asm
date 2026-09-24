BITS 32
setup_paging:
	xor eax,eax
	mov edi,0x2000
	mov ecx,0x1800
	rep stosd
	mov dword [0x2000],0x3003
	mov dword [0x3000],0x4003
	mov dword [0x3008],0x5003
	mov dword [0x3010],0x6003
	mov dword [0x3018],0x7003
	mov edi,0x4000
	mov eax,0x00000083
	mov ecx,2048
.map_loop:
	mov [edi],eax
	mov dword [edi+4],0
	add eax,0x200000
	add edi,8
	loop .map_loop
	ret
