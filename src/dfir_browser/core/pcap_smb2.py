"""Bounded SMB2 metadata only; no auth blob, file body or decryption.

Layout references: Microsoft MS-SMB2 2.2.1.2 (SYNC header), 2.2.13 (CREATE).
https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/fb188936-5050-48d3-b350-dc43059638a4
https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-smb2/e8fb45c1-a03d-44ca-b7ae-47385cfd7997
"""
from __future__ import annotations

COMMANDS=('NEGOTIATE','SESSION_SETUP','LOGOFF','TREE_CONNECT','TREE_DISCONNECT',
          'CREATE','CLOSE','FLUSH','READ','WRITE','LOCK','IOCTL','CANCEL','ECHO',
          'QUERY_DIRECTORY','CHANGE_NOTIFY','QUERY_INFO','SET_INFO','OPLOCK_BREAK')


def decode_smb2(payload: bytes):
    if payload.startswith((b'\xfdSMB',b'\xfcSMB')) or payload[4:8] in (b'\xfdSMB',b'\xfcSMB'):
        return {'protocol':'SMB','status':'unsupported_transform','items':[],
                'limitations':['Encrypted/compressed SMB transform is not decoded.']}
    start=0
    end=len(payload)
    framed=payload[:1]==b'\0' and payload[4:8]==b'\xfeSMB'
    if framed:
        start=4
        declared=int.from_bytes(payload[1:4],'big')
        end=min(end,start+declared)
    if payload[start:start+4]!=b'\xfeSMB':return None
    items=[];warnings=[]
    if framed and start+declared>len(payload):warnings.append('Truncated transport record; packet-local metadata only.')
    while start<end and len(items)<8:
        if end-start<64 or payload[start:start+4]!=b'\xfeSMB':
            warnings.append('Truncated or invalid SMB2 header');break
        def n(offset,width):return int.from_bytes(payload[start+offset:start+offset+width],'little')
        if n(4,2)!=64:
            warnings.append('Invalid SMB2 header StructureSize');break
        command=n(12,2);flags=n(16,4);following=n(20,4)
        if following and (following<64 or following%8 or start+following>end):
            warnings.append('Invalid or truncated compound offset');break
        stop=start+following if following else end
        response=bool(flags&1)
        item={'command':command,'command_name':COMMANDS[command] if command<len(COMMANDS) else 'UNKNOWN',
              'response':response,'status':f'0x{n(8,4):08x}' if response else None,
              'message_id':str(n(24,8)),'session_id':str(n(40,8)),
              'tree_id':None if flags&2 else n(36,4),'payload_offset':start,
              'async':bool(flags&2),'related_operations':bool(flags&4)}
        body=start+64
        if not response and not (flags&2):
            field=None
            if command==5 and stop-body<56 or command==3 and stop-body<8:
                warnings.append('Truncated SMB2 request body')
            if command==5 and stop-body>=56 and int.from_bytes(payload[body:body+2],'little')==57:
                field=('filename',int.from_bytes(payload[body+44:body+46],'little'),int.from_bytes(payload[body+46:body+48],'little'),120)
            if command==3 and stop-body>=8 and int.from_bytes(payload[body:body+2],'little')==9:
                field=('share_path',int.from_bytes(payload[body+4:body+6],'little'),int.from_bytes(payload[body+6:body+8],'little'),72)
            if field:
                name,offset,length,minimum=field
                if length<=4096 and not length%2 and offset>=minimum and start+offset+length<=stop:
                    try:
                        text=payload[start+offset:start+offset+length].decode('utf-16-le')
                        if len(text)>256:
                            item[name+'_preview']=text[:256];item[name+'_truncated']=True
                        else:item[name]=text
                    except UnicodeDecodeError:warnings.append('Invalid UTF-16LE name')
                else:warnings.append('Truncated or invalid SMB2 name range')
        items.append(item)
        if not following:break
        start+=following
    if len(items)==8 and following:warnings.append('Compound message cap reached')
    return {'protocol':'SMB2','status':'partial' if warnings else 'decoded','items':items,'warnings':warnings,
            'limitations':['Packet-local metadata only; TCP-split messages and additional transport records require separate inspection. No file/authentication body is returned.']}
