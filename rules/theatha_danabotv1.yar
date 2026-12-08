// Vendored copy of a public rule, not original work of this repository.
// Source: https://github.com/theatha/YARA_for_config_extraction/blob/7a9730fe3000e73b2c2c9df0f526f6d048e9f321/DanabotV1/Danabotv1.yar
// Pinned: https://raw.githubusercontent.com/theatha/YARA_for_config_extraction/7a9730fe3000e73b2c2c9df0f526f6d048e9f321/DanabotV1/Danabotv1.yar
// Author: theatha
// License: unspecified
// Fetched: 2026-12-08
// Techniques: match-offset-arithmetic
// Expect: pass

import "console"
rule DanabotV1_Config_Extraction {
	meta:
		author = "Taha Y."
		danabot_samples = "https://github.com/f0wl/danaConfig"
		
	strings:
		$s1 = {4D0069006E00690049006E00690074003A004500780063006500700074000000}

	condition:
		$s1 and console.hex("[+] OFFSET ", @s1+214) 
			and console.log("[+] C2-#1:") and console.log("octet-1: ",uint8(@s1+214)) 
			and console.log("octet-2: ",uint8(@s1+215)) and console.log("octet-3: ",uint8(@s1+216)) and console.log("octet-4: ",uint8(@s1+217)) 

			and console.log("[+] C2-#2:") and console.log("octet-1: ",uint8(@s1+224)) 
			and console.log("octet-2: ",uint8(@s1+225)) and console.log("octet-3: ",uint8(@s1+226)) and console.log("octet-4: ",uint8(@s1+227)) 

			and console.log("[+] C2-#3:") and console.log("octet-1: ",uint8(@s1+234)) 
			and console.log("octet-2: ",uint8(@s1+235)) and console.log("octet-3: ",uint8(@s1+236)) and console.log("octet-4: ",uint8(@s1+237)) 

			and console.log("[+] C2-#4:") and console.log("octet-1: ",uint8(@s1+244)) 
			and console.log("octet-2: ",uint8(@s1+245)) and console.log("octet-3: ",uint8(@s1+246)) and console.log("octet-4: ",uint8(@s1+247)) 

}