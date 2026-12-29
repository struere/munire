--!strict
-- Generated from tests/Interop/csprng_kat_vectors.json by:
--   python3 tests/Interop/csprng.py --write-luau
--   stylua tests/Interop/csprng_kat_vectors.luau

export type Op = {
	op: string,
	n: number?,
	min: number?,
	max: number?,
	entropy: string?,
}

export type Script = {
	name: string,
	seed: string,
	ops: { Op },
}

local scripts: { Script } = {
	{
		name = "empty-seed-basics",
		seed = "",
		ops = {
			{ op = "bytes", n = 0 },
			{ op = "bytes", n = 1 },
			{ op = "bytes", n = 31 },
			{ op = "bytes", n = 32 },
			{ op = "bytes", n = 33 },
			{ op = "bytes", n = 0 },
			{ op = "number" },
			{ op = "integer", min = 1, max = 1 },
			{ op = "integer", min = 0, max = 0 },
		},
	},
	{
		name = "one-byte-seed",
		seed = "42",
		ops = {
			{ op = "bytes", n = 10 },
			{ op = "number" },
			{ op = "integer", min = 0, max = 1 },
			{ op = "integer", min = 0, max = 2 },
			{ op = "integer", min = 0, max = 99 },
			{ op = "shuffle", n = 2 },
			{ op = "bytes", n = 16 },
		},
	},
	{
		name = "seed-32-refill-exact",
		seed = "11be6b18c5721fcc7926d3802dda8734e18e3be89542ef9c49f6a350fdaa5704",
		ops = {
			{ op = "bytes", n = 991 },
			{ op = "bytes", n = 1 },
			{ op = "bytes", n = 0 },
			{ op = "bytes", n = 1 },
			{ op = "number" },
			{ op = "bytes", n = 32 },
		},
	},
	{
		name = "seed-100-pool-straddle",
		seed = "5502af5c09b66310bd6a17c4711ecb7825d27f2cd98633e08d3ae79441ee9b48f5a24ffca95603b0"
			.. "5d0ab76411be6b18c5721fcc7926d3802dda8734e18e3be89542ef9c49f6a350fdaa5704b15e0bb8"
			.. "6512bf6c19c67320cd7a27d4812edb8835e28f3c",
		ops = {
			{ op = "bytes", n = 992 },
			{ op = "bytes", n = 993 },
			{ op = "number" },
			{ op = "integer", min = -50, max = 49 },
		},
	},
	{
		name = "long-seed-blake3-chunk",
		seed = "33e08d3ae79441ee9b48f5a24ffca95603b05d0ab76411be6b18c5721fcc7926d3802dda8734e18e"
			.. "3be89542ef9c49f6a350fdaa5704b15e0bb86512bf6c19c67320cd7a27d4812edb8835e28f3ce996"
			.. "43f09d4af7a451feab5805b25f0cb96613c06d1ac77421ce7b28d5822fdc8936e3903dea9744f19e"
			.. "4bf8a552ffac5906b3600dba6714c16e1bc87522cf7c29d68330dd8a37e4913eeb9845f29f4cf9a6"
			.. "5300ad5a07b4610ebb6815c26f1cc97623d07d2ad78431de8b38e5923fec9946f3a04dfaa75401ae"
			.. "5b08b5620fbc6916c3701dca7724d17e2bd88532df8c39e69340ed9a47f4a14efba85502af5c09b6"
			.. "6310bd6a17c4711ecb7825d27f2cd98633e08d3ae79441ee9b48f5a24ffca95603b05d0ab76411be"
			.. "6b18c5721fcc7926d3802dda8734e18e3be89542ef9c49f6a350fdaa5704b15e0bb86512bf6c19c6"
			.. "7320cd7a27d4812edb8835e28f3ce99643f09d4af7a451feab5805b25f0cb96613c06d1ac77421ce"
			.. "7b28d5822fdc8936e3903dea9744f19e4bf8a552ffac5906b3600dba6714c16e1bc87522cf7c29d6"
			.. "8330dd8a37e4913eeb9845f29f4cf9a65300ad5a07b4610ebb6815c26f1cc97623d07d2ad78431de"
			.. "8b38e5923fec9946f3a04dfaa75401ae5b08b5620fbc6916c3701dca7724d17e2bd88532df8c39e6"
			.. "9340ed9a47f4a14efba85502af5c09b66310bd6a17c4711ecb7825d27f2cd98633e08d3ae79441ee"
			.. "9b48f5a24ffca95603b05d0ab76411be6b18c5721fcc7926d3802dda8734e18e3be89542ef9c49f6"
			.. "a350fdaa5704b15e0bb86512bf6c19c67320cd7a27d4812edb8835e28f3ce99643f09d4af7a451fe"
			.. "ab5805b25f0cb96613c06d1ac77421ce7b28d5822fdc8936e3903dea9744f19e4bf8a552ffac5906"
			.. "b3600dba6714c16e1bc87522cf7c29d68330dd8a37e4913eeb9845f29f4cf9a65300ad5a07b4610e"
			.. "bb6815c26f1cc97623d07d2ad78431de8b38e5923fec9946f3a04dfaa75401ae5b08b5620fbc6916"
			.. "c3701dca7724d17e2bd88532df8c39e69340ed9a47f4a14efba85502af5c09b66310bd6a17c4711e"
			.. "cb7825d27f2cd98633e08d3ae79441ee9b48f5a24ffca95603b05d0ab76411be6b18c5721fcc7926"
			.. "d3802dda8734e18e3be89542ef9c49f6a350fdaa5704b15e0bb86512bf6c19c67320cd7a27d4812e"
			.. "db8835e28f3ce99643f09d4af7a451feab5805b25f0cb96613c06d1ac77421ce7b28d5822fdc8936"
			.. "e3903dea9744f19e4bf8a552ffac5906b3600dba6714c16e1bc87522cf7c29d68330dd8a37e4913e"
			.. "eb9845f29f4cf9a65300ad5a07b4610ebb6815c26f1cc97623d07d2ad78431de8b38e5923fec9946"
			.. "f3a04dfaa75401ae5b08b5620fbc6916c3701dca7724d17e2bd88532df8c39e69340ed9a47f4a14e",
		ops = {
			{ op = "bytes", n = 64 },
			{ op = "number" },
			{ op = "integer", min = 0, max = 99 },
			{
				op = "reseed",
				entropy = "7724d17e2bd88532df8c39e69340ed9a47f4a14efba85502af5c09b66310bd6a17c4711ecb7825d2"
					.. "7f2cd98633e08d3ae79441ee9b48f5a24ffca95603b05d0ab76411be6b18c5721fcc7926d3802dda"
					.. "8734e18e3be89542ef9c49f6a350fdaa5704b15e0bb86512bf6c19c67320cd7a27d4812edb8835e2"
					.. "8f3ce99643f09d4af7a451feab5805b25f0cb96613c06d1ac77421ce7b28d5822fdc8936e3903dea"
					.. "9744f19e4bf8a552ffac5906b3600dba6714c16e1bc87522cf7c29d68330dd8a37e4913eeb9845f2"
					.. "9f4cf9a65300ad5a07b4610ebb6815c26f1cc97623d07d2ad78431de8b38e5923fec9946f3a04dfa"
					.. "a75401ae5b08b5620fbc6916c3701dca7724d17e2bd88532df8c39e69340ed9a47f4a14efba85502"
					.. "af5c09b66310bd6a17c4711ecb7825d27f2cd98633e08d3ae79441ee9b48f5a24ffca95603b05d0a"
					.. "b76411be6b18c5721fcc7926d3802dda8734e18e3be89542ef9c49f6a350fdaa5704b15e0bb86512"
					.. "bf6c19c67320cd7a27d4812edb8835e28f3ce99643f09d4af7a451feab5805b25f0cb96613c06d1a"
					.. "c77421ce7b28d5822fdc8936e3903dea9744f19e4bf8a552ffac5906b3600dba6714c16e1bc87522"
					.. "cf7c29d68330dd8a37e4913eeb9845f29f4cf9a65300ad5a07b4610ebb6815c26f1cc97623d07d2a"
					.. "d78431de8b38e5923fec9946f3a04dfaa75401ae5b08b5620fbc6916c3701dca7724d17e2bd88532"
					.. "df8c39e69340ed9a47f4a14efba85502af5c09b66310bd6a17c4711ecb7825d27f2cd98633e08d3a"
					.. "e79441ee9b48f5a24ffca95603b05d0ab76411be6b18c5721fcc7926d3802dda8734e18e3be89542"
					.. "ef9c49f6a350fdaa5704b15e0bb86512bf6c19c67320cd7a27d4812edb8835e28f3ce99643f09d4a"
					.. "f7a451feab5805b25f0cb96613c06d1ac77421ce7b28d5822fdc8936e3903dea9744f19e4bf8a552"
					.. "ffac5906b3600dba6714c16e1bc87522cf7c29d68330dd8a37e4913eeb9845f29f4cf9a65300ad5a"
					.. "07b4610ebb6815c26f1cc97623d07d2ad78431de8b38e5923fec9946f3a04dfaa75401ae5b08b562"
					.. "0fbc6916c3701dca7724d17e2bd88532df8c39e69340ed9a47f4a14efba85502af5c09b66310bd6a"
					.. "17c4711ecb7825d27f2cd98633e08d3ae79441ee9b48f5a24ffca95603b05d0ab76411be6b18c572"
					.. "1fcc7926d3802dda8734e18e3be89542ef9c49f6a350fdaa5704b15e0bb86512bf6c19c67320cd7a"
					.. "27d4812edb8835e28f3ce99643f09d4af7a451feab5805b25f0cb96613c06d1ac77421ce7b28d582"
					.. "2fdc8936e3903dea9744f19e4bf8a552ffac5906b3600dba6714c16e1bc87522cf7c29d68330dd8a"
					.. "37e4913eeb9845f29f4cf9a65300ad5a07b4610ebb6815c26f1cc97623d07d2ad78431de8b38e592"
					.. "3fec9946f3a04dfaa75401ae5b08b5620fbc6916c3701dca7724d17e2bd88532df8c39e69340ed9a"
					.. "47f4a14efba85502af5c09b66310bd6a17c4711ecb7825d27f2cd98633e08d3ae79441ee9b48f5a2"
					.. "4ffca95603b05d0ab76411be6b18c5721fcc7926d3802dda8734e18e3be89542ef9c49f6a350fdaa"
					.. "5704b15e0bb86512bf6c19c67320cd7a27d4812edb8835e28f3ce99643f09d4af7a451feab5805b2"
					.. "5f0cb96613c06d1ac77421ce7b28d5822fdc8936e3903dea9744f19e4bf8a552ffac5906b3600dba",
			},
			{ op = "bytes", n = 64 },
		},
	},
	{
		name = "large-bytes-2000-5000",
		seed = "6c61726765",
		ops = {
			{ op = "bytes", n = 2000 },
			{ op = "bytes", n = 5000 },
			{ op = "bytes", n = 32 },
			{ op = "number" },
		},
	},
	{
		name = "word4-discard-alignments",
		seed = "77342d616c69676e",
		ops = {
			{ op = "bytes", n = 991 },
			{ op = "integer", min = 0, max = 99 },
			{ op = "bytes", n = 16 },
			{ op = "reseed", entropy = "7231" },
			{ op = "bytes", n = 990 },
			{ op = "integer", min = 0, max = 99 },
			{ op = "bytes", n = 16 },
			{ op = "reseed", entropy = "7232" },
			{ op = "bytes", n = 989 },
			{ op = "integer", min = 0, max = 99 },
			{ op = "bytes", n = 16 },
			{ op = "reseed", entropy = "7233" },
			{ op = "bytes", n = 988 },
			{ op = "integer", min = 0, max = 99 },
			{ op = "bytes", n = 16 },
		},
	},
	{
		name = "word8-discard-alignments",
		seed = "77382d616c69676e",
		ops = {
			{ op = "bytes", n = 991 },
			{ op = "number" },
			{ op = "reseed", entropy = "6131" },
			{ op = "bytes", n = 990 },
			{ op = "number" },
			{ op = "reseed", entropy = "6132" },
			{ op = "bytes", n = 989 },
			{ op = "number" },
			{ op = "reseed", entropy = "6133" },
			{ op = "bytes", n = 988 },
			{ op = "integer", min = 0, max = 4294967296 },
			{ op = "reseed", entropy = "6134" },
			{ op = "bytes", n = 987 },
			{ op = "number" },
			{ op = "reseed", entropy = "6135" },
			{ op = "bytes", n = 986 },
			{ op = "number" },
			{ op = "reseed", entropy = "6136" },
			{ op = "bytes", n = 985 },
			{ op = "number" },
			{ op = "reseed", entropy = "6137" },
			{ op = "bytes", n = 984 },
			{ op = "number" },
			{ op = "bytes", n = 8 },
		},
	},
	{
		name = "integer-small-and-signed",
		seed = "696e742d736d616c6c",
		ops = {
			{ op = "integer", min = 7, max = 7 },
			{ op = "integer", min = -7, max = -7 },
			{ op = "integer", min = 9007199254740992, max = 9007199254740992 },
			{ op = "integer", min = -9007199254740992, max = -9007199254740992 },
			{ op = "bytes", n = 4 },
			{ op = "integer", min = 0, max = 1 },
			{ op = "integer", min = 0, max = 2 },
			{ op = "integer", min = 0, max = 99 },
			{ op = "integer", min = -50, max = -10 },
			{ op = "integer", min = -50, max = 49 },
			{ op = "integer", min = 0, max = 2097151 },
			{ op = "integer", min = -1048576, max = 1048575 },
		},
	},
	{
		name = "integer-lemire-rejection",
		seed = "6c656d6972652d31393338",
		ops = {
			{ op = "integer", min = 0, max = 2096128 },
			{ op = "bytes", n = 8 },
			{ op = "reseed", entropy = "7365636f6e64" },
			{ op = "integer", min = 0, max = 2096128 },
			{ op = "integer", min = 0, max = 2096128 },
			{ op = "integer", min = 0, max = 2096128 },
			{ op = "bytes", n = 16 },
		},
	},
	{
		name = "integer-lemire-rejection-2",
		seed = "6c656d6972652d37343730",
		ops = {
			{ op = "integer", min = 0, max = 2096128 },
			{ op = "bytes", n = 12 },
			{ op = "integer", min = -1000000, max = 1096128 },
			{ op = "bytes", n = 4 },
		},
	},
	{
		name = "integer-boundaries-32bit",
		seed = "696e742d3332626974",
		ops = {
			{ op = "integer", min = 0, max = 2097152 },
			{ op = "integer", min = 0, max = 2097152 },
			{ op = "integer", min = 0, max = 2097152 },
			{ op = "integer", min = 0, max = 2097152 },
			{ op = "integer", min = 0, max = 2097152 },
			{ op = "integer", min = 0, max = 2097152 },
			{ op = "integer", min = 0, max = 2097152 },
			{ op = "integer", min = 0, max = 2097152 },
			{ op = "integer", min = 0, max = 2147483648 },
			{ op = "integer", min = 0, max = 2147483648 },
			{ op = "integer", min = 0, max = 2147483648 },
			{ op = "integer", min = 0, max = 2147483648 },
			{ op = "integer", min = 0, max = 2147483648 },
			{ op = "integer", min = 0, max = 2147483648 },
			{ op = "integer", min = 0, max = 4294967295 },
			{ op = "integer", min = -2147483648, max = 2147483647 },
			{ op = "bytes", n = 16 },
		},
	},
	{
		name = "integer-boundaries-53bit",
		seed = "696e742d3533626974",
		ops = {
			{ op = "integer", min = 0, max = 4294967296 },
			{ op = "integer", min = 0, max = 4294967296 },
			{ op = "integer", min = 0, max = 4294967296 },
			{ op = "integer", min = 0, max = 4294967296 },
			{ op = "integer", min = 0, max = 4294967296 },
			{ op = "integer", min = 0, max = 4294967296 },
			{ op = "integer", min = 0, max = 4294967296 },
			{ op = "integer", min = 0, max = 4294967296 },
			{ op = "integer", min = 0, max = 1099511627775 },
			{ op = "integer", min = -4503599627370496, max = 4503599627370495 },
			{ op = "integer", min = -9007199254740992, max = -1 },
			{ op = "integer", min = 0, max = 9007199254740991 },
			{ op = "integer", min = -1000000000000, max = 1000000000000 },
			{ op = "bytes", n = 16 },
		},
	},
	{
		name = "shuffle-edge-and-deck",
		seed = "73687566666c652d6465636b",
		ops = {
			{ op = "shuffle", n = 0 },
			{ op = "shuffle", n = 1 },
			{ op = "bytes", n = 4 },
			{ op = "shuffle", n = 2 },
			{ op = "shuffle", n = 10 },
			{ op = "shuffle", n = 52 },
			{ op = "bytes", n = 16 },
		},
	},
	{
		name = "reseed-mid-stream-and-empty",
		seed = "7265736565642d74657374",
		ops = {
			{ op = "bytes", n = 100 },
			{ op = "reseed", entropy = "deadbeef01020304" },
			{ op = "bytes", n = 32 },
			{ op = "number" },
			{ op = "reseed", entropy = "" },
			{ op = "bytes", n = 32 },
			{ op = "reseed", entropy = "" },
			{ op = "bytes", n = 32 },
		},
	},
	{
		name = "interleaved-split-and-refill",
		seed = "ab5805b25f0cb96613c06d1ac77421ce7b",
		ops = {
			{ op = "bytes", n = 1 },
			{ op = "bytes", n = 3 },
			{ op = "bytes", n = 5 },
			{ op = "bytes", n = 983 },
			{ op = "bytes", n = 0 },
			{ op = "number" },
			{ op = "integer", min = 0, max = 2097152 },
			{ op = "shuffle", n = 10 },
			{ op = "bytes", n = 33 },
			{ op = "reseed", entropy = "cafe" },
			{ op = "bytes", n = 993 },
			{ op = "bytes", n = 0 },
		},
	},
	{
		name = "rejection-across-pool-boundary",
		seed = "626f756e646172792d72656a656374",
		ops = {
			{ op = "bytes", n = 988 },
			{ op = "integer", min = 0, max = 2097152 },
			{ op = "integer", min = 0, max = 2097152 },
			{ op = "integer", min = 0, max = 2097152 },
			{ op = "bytes", n = 988 },
			{ op = "integer", min = 0, max = 4294967296 },
			{ op = "integer", min = 0, max = 4294967296 },
			{ op = "bytes", n = 16 },
		},
	},
	{
		name = "straddle-numbers-and-integers",
		seed = "7374726164646c652d636c65616e",
		ops = {
			{ op = "bytes", n = 984 },
			{ op = "number" },
			{ op = "number" },
			{ op = "bytes", n = 976 },
			{ op = "integer", min = 0, max = 2147483648 },
			{ op = "integer", min = 0, max = 2147483648 },
			{ op = "integer", min = 0, max = 4294967296 },
			{ op = "bytes", n = 8 },
		},
	},
}

return scripts
