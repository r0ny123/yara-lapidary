// Vendored copy of a public rule, not original work of this repository.
// Source: https://github.com/poonia80ravi/Yara_Rules/blob/ee330c25b1185e71476b192ac80b4dd2e11d25b5/windows/win.dilljuice_w1.yar
// Pinned: https://raw.githubusercontent.com/poonia80ravi/Yara_Rules/ee330c25b1185e71476b192ac80b4dd2e11d25b5/windows/win.dilljuice_w1.yar
// Author: poonia80ravi
// License: unspecified
// Fetched: 2026-12-02
// Techniques: match-offset-arithmetic, read-arithmetic
// Expect: pass

rule win_dilljuice_w1 {
    meta:
        author = "FireEye"
        source = "https://www.youtube.com/watch?v=a_CYCoL81bw"
        date = "2019-07-08"
        description = "Detection of DILLJUICE.B through its dropper"
        malpedia_reference = "https://malpedia.caad.fkie.fraunhofer.de/details/win.dilljuice"
        malpedia_version = "20190708"
        malpedia_license = "CC BY-NC-SA 4.0"
        malpedia_sharing = "TLP:WHITE"
	strings:
	    $b = { ff 2f fa ff }
	condition:
	    uint16(0) == 0x5a4d and $b and for any i in (#b): 
	    (((uint32(@b[i]+0x4)+uint32(@b[i]+0x8))%0xff)^uint8(@b[i]+0xc) 
		    == 0x4d and 
	    ((uint32(@b[i]+0x4)+2*uint32(@b[i]+0x8))%0xff)^uint8(@b[i]+0xd) 
		    == 0x5a)
}
