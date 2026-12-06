package cose

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"reflect"
	"strconv"
	"testing"
)

func TestKey_ParamBytes(t *testing.T) {
	key := &Key{
		Params: map[any]any{
			int64(-1): []byte{1},
			2:         []byte{2},
			uint16(3): []byte{3},
			"foo":     ed25519.PublicKey([]byte{4}),
			5:         5,
		},
	}
	tests := []struct {
		label any
		want  []byte
		want1 bool
	}{
		{int64(-1), []byte{1}, true},
		{2, []byte{2}, true},
		{uint16(3), []byte{3}, true},
		{3, nil, false},
		{5, nil, false},
		{"foo", []byte{4}, true},
		{"bar", nil, false},
	}
	for i, tt := range tests {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			got, got1 := key.ParamBytes(tt.label)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Key.ParamBytes() got = %v, want %v", got, tt.want)
			}
			if got1 != tt.want1 {
				t.Errorf("Key.ParamBytes() got1 = %v, want %v", got1, tt.want1)
			}
		})
	}
}

func TestKey_ParamInt(t *testing.T) {
	type i16 int16
	type u16 uint16
	key := &Key{
		Params: map[any]any{
			int64(-1): 1,
			2:         int8(2),
			uint16(3): i16(3),
			uint16(6): u16(3),
			"foo":     -4,
			5:         []byte{5},
		},
	}
	tests := []struct {
		label any
		want  int64
		want1 bool
	}{
		{int64(-1), 1, true},
		{2, 2, true},
		{uint16(3), 3, true},
		{3, 0, false},
		{5, 0, false},
		{uint16(6), 0, false},
		{"foo", -4, true},
		{"bar", 0, false},
	}
	for i, tt := range tests {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			got, got1 := key.ParamInt(tt.label)
			if got != tt.want {
				t.Errorf("Key.ParamInt() got = %v, want %v", got, tt.want)
			}
			if got1 != tt.want1 {
				t.Errorf("Key.ParamInt() got1 = %v, want %v", got1, tt.want1)
			}
		})
	}
}

func TestKey_ParamUint(t *testing.T) {
	type i16 int16
	type u16 uint16
	key := &Key{
		Params: map[any]any{
			int64(-1): 1,
			2:         int8(2),
			uint16(3): i16(3),
			4:         i16(-3),
			uint16(6): u16(3),
			"foo":     -4,
			5:         []byte{5},
		},
	}
	tests := []struct {
		label any
		want  uint64
		want1 bool
	}{
		{int64(-1), 1, true},
		{2, 2, true},
		{uint16(3), 3, true},
		{uint16(6), 3, true},
		{4, 0, false},
		{3, 0, false},
		{5, 0, false},
		{"foo", 0, false},
		{"bar", 0, false},
	}
	for i, tt := range tests {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			got, got1 := key.ParamUint(tt.label)
			if got != tt.want {
				t.Errorf("Key.ParamUint() got = %v, want %v", got, tt.want)
			}
			if got1 != tt.want1 {
				t.Errorf("Key.ParamUint() got1 = %v, want %v", got1, tt.want1)
			}
		})
	}
}

func TestKey_ParamString(t *testing.T) {
	type str string
	key := &Key{
		Params: map[any]any{
			1:   "foo",
			"2": str("bar"),
			3:   []byte("baz"),
			4:   5,
		},
	}
	tests := []struct {
		label any
		want  string
		want1 bool
	}{
		{1, "foo", true},
		{"2", "bar", true},
		{3, "", false},
		{4, "", false},
	}
	for i, tt := range tests {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			got, got1 := key.ParamString(tt.label)
			if got != tt.want {
				t.Errorf("Key.ParamString() got = %v, want %v", got, tt.want)
			}
			if got1 != tt.want1 {
				t.Errorf("Key.ParamString() got1 = %v, want %v", got1, tt.want1)
			}
		})
	}
}

func TestKey_ParamBool(t *testing.T) {
	type boo bool
	key := &Key{
		Params: map[any]any{
			1:   true,
			"2": boo(false),
			3:   []byte("baz"),
			4:   5,
		},
	}
	tests := []struct {
		label any
		want  bool
		want1 bool
	}{
		{1, true, true},
		{"2", false, true},
		{3, false, false},
		{4, false, false},
	}
	for i, tt := range tests {
		t.Run(strconv.Itoa(i), func(t *testing.T) {
			got, got1 := key.ParamBool(tt.label)
			if got != tt.want {
				t.Errorf("Key.ParamBool() got = %v, want %v", got, tt.want)
			}
			if got1 != tt.want1 {
				t.Errorf("Key.ParamBool() got1 = %v, want %v", got1, tt.want1)
			}
		})
	}
}

func TestKeyOp_String(t *testing.T) {
	tests := []struct {
		op   KeyOp
		want string
	}{
		{KeyOpReserved, "Reserved"},
		{KeyOpSign, "sign"},
		{KeyOpVerify, "verify"},
		{KeyOpEncrypt, "encrypt"},
		{KeyOpDecrypt, "decrypt"},
		{KeyOpWrapKey, "wrapKey"},
		{KeyOpUnwrapKey, "unwrapKey"},
		{KeyOpDeriveKey, "deriveKey"},
		{KeyOpDeriveBits, "deriveBits"},
		{KeyOpMACCreate, "MAC create"},
		{KeyOpMACVerify, "MAC verify"},
		{42, "unknown key_op value 42"},
	}

	for _, tt := range tests {
		if got := tt.op.String(); got != tt.want {
			t.Errorf("KeyOp.String() = %v, want %v", got, tt.want)
		}
	}
}

func TestKey_UnmarshalCBOR(t *testing.T) {
	tests := []struct {
		name    string
		data    []byte
		want    *Key
		wantErr string
	}{
		{
			name: "invalid COSE_Key CBOR type",
			data: []byte{
				0x82,       // array(2)
				0x01, 0x01, // kty: OKP
			},
			want:    nil,
			wantErr: "cbor: cannot unmarshal array into Go value of type map[interface {}]interface {}",
		}, {
			name: "invalid kty value",
			data: []byte{
				0xa2,             // map(2)
				0x01, 0x41, 0x01, // kty: bytes(1)
				0x02, 0x43, 0x01, 0x02, 0x03, // kdi: bytes(3)
			},
			want:    nil,
			wantErr: "kty: invalid type: expected int64, got []uint8",
		}, {
			name: "missing kty",
			data: []byte{
				0xa1,             // map(1)
				0x02, 0x41, 0x01, // kdi: bytes(1)
			},
			want:    nil,
			wantErr: "kty: missing",
		}, {
			name: "invalid key type",
			data: []byte{
				0xa1,       // map (2)
				0x01, 0x00, // kty: invalid
			},
			want:    nil,
			wantErr: "kty: invalid value 0",
		}, {
			name: "invalid kdi type",
			data: []byte{
				0xa2,       // map(2)
				0x01, 0x01, // kty: OKP
				0x02, 0x01, // kdi: int(1)
			},
			want:    nil,
			wantErr: "kid: invalid type: expected []uint8, got int64",
		}, {
			name: "invalid alg type",
			data: []byte{
				0xa2,       // map(2)
				0x01, 0x01, // kty: OKP
				0x03, 0x41, 0x01, // alg: bstr(1)
			},
			want:    nil,
			wantErr: "alg: invalid type: expected int64, got []uint8",
		}, {
			name: "invalid key_ops type",
			data: []byte{
				0xa2,       // map(2)
				0x01, 0x01, // kty: OKP
				0x04, 0x41, 0x01, // key_ops: bstr (1)
			},
			want:    nil,
			wantErr: "key_ops: invalid type: expected []any, got []uint8",
		}, {
			name: "unknown key_ops entry value",
			data: []byte{
				0xa2,       // map(2)
				0x01, 0x01, // kty: OKP
				0x04, 0x82, // key_ops: array (2)
				0x02,                   // verify
				0x63, 0x66, 0x6f, 0x6f, // tstr: foo
			},
			want:    nil,
			wantErr: `key_ops: unknown entry value "foo"`,
		}, {
			name: "invalid key_ops entry type",
			data: []byte{
				0xa2,       // map(2)
				0x01, 0x01, // kty: OKP
				0x04, 0x82, // key_ops: array (2)
				0x02, // verify
				0xf6, // nil
			},
			want:    nil,
			wantErr: `key_ops: invalid entry type <nil>`,
		}, {
			name: "invalid base_iv type",
			data: []byte{
				0xa2,       // map(2)
				0x01, 0x01, // kty: OKP
				0x05, 0x01, // base_iv: int (1)
			},
			want:    nil,
			wantErr: "base_iv: invalid type: expected []uint8, got int64",
		}, {
			name: "custom key invalid param type",
			data: []byte{
				0xa3,                               // map (3)
				0x01, 0x3a, 0x00, 0x01, 0x11, 0x6f, // kty: -70000
				0x20, 0x06, // 0x20: 0x06
				0xf6, 0xf6, // nil: nil
			},
			want:    nil,
			wantErr: "invalid label type <nil>",
		}, {
			name: "duplicated param",
			data: []byte{
				0xa3,       // map(3)
				0x01, 0x01, // kty: OKP
				0x18, 0x66, 0x18, 0x67, // 66: 67
				0x18, 0x66, 0x18, 0x47, // 66: 47
			},
			want:    nil,
			wantErr: `cbor: found duplicate map key 102 at map element index 2`,
		}, {
			name: "duplicated kty",
			data: []byte{
				0xa3,       // map(3)
				0x01, 0x01, // kty: OKP
				0x02, 0x41, 0x01, // kdi: bytes(1)
				0x01, 0x01, // kty: OKP (duplicated)
			},
			want:    nil,
			wantErr: `cbor: found duplicate map key 1 at map element index 2`,
		}, {
			name: "OKP missing curve",
			data: []byte{
				0xa1,       // map (2)
				0x01, 0x01, // kty: OKP
			},
			want:    nil,
			wantErr: "invalid key: required parameters missing",
		}, {
			name: "EC2 missing curve",
			data: []byte{
				0xa1,       // map (2)
				0x01, 0x02, // kty: EC2
			},
			want:    nil,
			wantErr: "invalid key: required parameters missing",
		}, {
			name: "OKP invalid curve",
			data: []byte{
				0xa3,       // map (3)
				0x01, 0x01, // kty: OKP
				0x20, 0x01, // curve: CurveP256
				0x21, 0x58, 0x20, //  x-coordinate: bytes(32)
				0x15, 0x52, 0x2e, 0xf1, 0x57, 0x29, 0xcc, 0xf3, // 32-byte value
				0x95, 0x09, 0xea, 0x5c, 0x15, 0xa2, 0x6b, 0xe9,
				0x49, 0xe3, 0x88, 0x07, 0xa5, 0xc2, 0x6e, 0xf9,
				0x28, 0x14, 0x87, 0xef, 0x4a, 0xe6, 0x7b, 0x46,
			},
			want:    nil,
			wantErr: "invalid key: curve not supported for the given key type",
		}, {
			name: "EC2 invalid curve",
			data: []byte{
				0xa4,       // map (4)
				0x01, 0x02, // kty: EC2
				0x20, 0x06, // curve: CurveEd25519
				0x21, 0x58, 0x20, //  x-coordinate: bytes(32)
				0x15, 0x52, 0x2e, 0xf1, 0x57, 0x29, 0xcc, 0xf3, // 32-byte value
				0x95, 0x09, 0xea, 0x5c, 0x15, 0xa2, 0x6b, 0xe9,
				0x49, 0xe3, 0x88, 0x07, 0xa5, 0xc2, 0x6e, 0xf9,
				0x28, 0x14, 0x87, 0xef, 0x4a, 0xe6, 0x7b, 0x46,
				0x22, 0x58, 0x20, //  y-coordinate: bytes(32)
				0x15, 0x52, 0x2e, 0xf1, 0x57, 0x29, 0xcc, 0xf3, // 32-byte value
				0x95, 0x09, 0xea, 0x5c, 0x15, 0xa2, 0x6b, 0xe9,
				0x49, 0xe3, 0x88, 0x07, 0xa5, 0xc2, 0x6e, 0xf9,
				0x28, 0x14, 0x87, 0xef, 0x4a, 0xe6, 0x7b, 0x46,
			},
			want:    nil,
			wantErr: "invalid key: curve not supported for the given key type",
		}, {
			name: "Symmetric missing K",
			data: []byte{
				0xa1,       // map (1)
				0x01, 0x04, // kty: Symmetric
			},
			want:    nil,
			wantErr: "invalid key: required parameters missing",
		}, {
			name: "EC2 invalid algorithm",
			data: []byte{
				0xa4,       // map (3)
				0x01, 0x01, // kty: OKP
				0x03, 0x26, // alg: ECDSA w/ SHA-256
				0x20, 0x06, // curve: Ed25519
				0x21, 0x58, 0x20, //  x-coordinate: bytes(32)
				0x15, 0x52, 0x2e, 0xf1, 0x57, 0x29, 0xcc, 0xf3, // 32-byte value
				0x95, 0x09, 0xea, 0x5c, 0x15, 0xa2, 0x6b, 0xe9,
				0x49, 0xe3, 0x88, 0x07, 0xa5, 0xc2, 0x6e, 0xf9,
				0x28, 0x14, 0x87, 0xef, 0x4a, 0xe6, 0x7b, 0x46,
			},
			want:    nil,
			wantErr: `algorithm "ES256" not supported for curve "Ed25519"`,
		}, {
			name: "custom key",
			data: []byte{
				0xa3,                               // map (3)
				0x01, 0x3a, 0x00, 0x01, 0x11, 0x6f, // kty: -70000
				0x20, 0x06, // 0x20: 0x06
				0x61, 0x66, 0x63, 0x66, 0x6f, 0x6f, // 0x21: foo
			},
			want: &Key{
				Type: -70000,
				Params: map[any]any{
					int64(-1): int64(6),
					"f":       "foo",
				},
			},
		}, {
			name: "OKP",
			data: []byte{
				0xa6,       // map (6)
				0x01, 0x01, // kty: OKP
				0x03, 0x27, //  alg: EdDSA w/ Ed25519
				0x04,                         // key ops
				0x82,                         // array (2)
				0x02,                         // verify
				0x64, 0x73, 0x69, 0x67, 0x6e, // tstr: sign
				0x05, 0x43, 0x03, 0x02, 0x01, // base_iv: bytes (5)
				0x20, 0x06, // curve: Ed25519
				0x21, 0x58, 0x20, //  x-coordinate: bytes(32)
				0x15, 0x52, 0x2e, 0xf1, 0x57, 0x29, 0xcc, 0xf3, // 32-byte value
				0x95, 0x09, 0xea, 0x5c, 0x15, 0xa2, 0x6b, 0xe9,
				0x49, 0xe3, 0x88, 0x07, 0xa5, 0xc2, 0x6e, 0xf9,
				0x28, 0x14, 0x87, 0xef, 0x4a, 0xe6, 0x7b, 0x46,
			},
			want: &Key{
				Type:      KeyTypeOKP,
				Algorithm: AlgorithmEdDSA,
				Ops:       []KeyOp{KeyOpVerify, KeyOpSign},
				BaseIV:    []byte{0x03, 0x02, 0x01},
				Params: map[any]any{
					KeyLabelOKPCurve: CurveEd25519,
					KeyLabelOKPX: []byte{
						0x15, 0x52, 0x2e, 0xf1, 0x57, 0x29, 0xcc, 0xf3,
						0x95, 0x09, 0xea, 0x5c, 0x15, 0xa2, 0x6b, 0xe9,
						0x49, 0xe3, 0x88, 0x07, 0xa5, 0xc2, 0x6e, 0xf9,
						0x28, 0x14, 0x87, 0xef, 0x4a, 0xe6, 0x7b, 0x46,
					},
				},
			},
			wantErr: "",
		}, {
			name: "Symmetric",
			data: []byte{
				0xa2,       // map (2)
				0x01, 0x04, // kty: Symmetric
				0x20, 0x58, 0x20, //  k: bytes(32)
				0x15, 0x52, 0x2e, 0xf1, 0x57, 0x29, 0xcc, 0xf3, // 32-byte value
				0x95, 0x09, 0xea, 0x5c, 0x15, 0xa2, 0x6b, 0xe9,
				0x49, 0xe3, 0x88, 0x07, 0xa5, 0xc2, 0x6e, 0xf9,
				0x28, 0x14, 0x87, 0xef, 0x4a, 0xe6, 0x7b, 0x46,
			},
			want: &Key{
				Type: KeyTypeSymmetric,
				Params: map[any]any{
					KeyLabelSymmetricK: []byte{
						0x15, 0x52, 0x2e, 0xf1, 0x57, 0x29, 0xcc, 0xf3,
						0x95, 0x09, 0xea, 0x5c, 0x15, 0xa2, 0x6b, 0xe9,
						0x49, 0xe3, 0x88, 0x07, 0xa5, 0xc2, 0x6e, 0xf9,
						0x28, 0x14, 0x87, 0xef, 0x4a, 0xe6, 0x7b, 0x46,
					},
				},
			},
			wantErr: "",
		},
		// The following sample is taken from RFC8152 C.7.1.
		{
			name: "EC2 P-256 public",
			data: mustHexToBytes("a5" +
				"0102" +
				"0258246d65726961646f632e6272616e64796275636b406275636b6c616e642e6578616d706c65" +
				"2001" +
				"21582065eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d" +
				"2258201e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c"),
			want: &Key{
				Type: KeyTypeEC2,
				ID:   []byte("meriadoc.brandybuck@buckland.example"),
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
					KeyLabelEC2X:     mustHexToBytes("65eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d"),
					KeyLabelEC2Y:     mustHexToBytes("1e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c"),
				},
			},
		},
		{
			name: "EC2 P-521 public",
			data: mustHexToBytes("a5" +
				"0102" +
				"02581e62696c626f2e62616767696e7340686f626269746f6e2e6578616d706c65" +
				"2003" +
				"2158420072992cb3ac08ecf3e5c63dedec0d51a8c1f79ef2f82f94f3c737bf5de7986671eac625fe8257bbd0394644caaa3aaf8f27a4585fbbcad0f2457620085e5c8f42ad" +
				"22584201dca6947bce88bc5790485ac97427342bc35f887d86d65a089377e247e60baa55e4e8501e2ada5724ac51d6909008033ebc10ac999b9d7f5cc2519f3fe1ea1d9475"),
			want: &Key{
				Type: KeyTypeEC2,
				ID:   []byte("bilbo.baggins@hobbiton.example"),
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP521,
					KeyLabelEC2X:     mustHexToBytes("0072992cb3ac08ecf3e5c63dedec0d51a8c1f79ef2f82f94f3c737bf5de7986671eac625fe8257bbd0394644caaa3aaf8f27a4585fbbcad0f2457620085e5c8f42ad"),
					KeyLabelEC2Y:     mustHexToBytes("01dca6947bce88bc5790485ac97427342bc35f887d86d65a089377e247e60baa55e4e8501e2ada5724ac51d6909008033ebc10ac999b9d7f5cc2519f3fe1ea1d9475"),
				},
			},
		},
		// The following samples are taken from RFC8152 C.7.2.
		{
			name: "EC2 P-256 private",
			data: mustHexToBytes("a6" +
				"0102" +
				"0258246d65726961646f632e6272616e64796275636b406275636b6c616e642e6578616d706c65" +
				"2001" +
				"21582065eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d" +
				"2258201e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c" +
				"235820aff907c99f9ad3aae6c4cdf21122bce2bd68b5283e6907154ad911840fa208cf"),
			want: &Key{
				Type: KeyTypeEC2,
				ID:   []byte("meriadoc.brandybuck@buckland.example"),
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
					KeyLabelEC2X:     mustHexToBytes("65eda5a12577c2bae829437fe338701a10aaa375e1bb5b5de108de439c08551d"),
					KeyLabelEC2Y:     mustHexToBytes("1e52ed75701163f7f9e40ddf9f341b3dc9ba860af7e0ca7ca7e9eecd0084d19c"),
					KeyLabelEC2D:     mustHexToBytes("aff907c99f9ad3aae6c4cdf21122bce2bd68b5283e6907154ad911840fa208cf"),
				},
			},
		}, {
			name: "EC2 P-521 private",
			data: mustHexToBytes("a6" +
				"0102" +
				"02581e62696c626f2e62616767696e7340686f626269746f6e2e6578616d706c65" +
				"2003" +
				"2158420072992cb3ac08ecf3e5c63dedec0d51a8c1f79ef2f82f94f3c737bf5de7986671eac625fe8257bbd0394644caaa3aaf8f27a4585fbbcad0f2457620085e5c8f42ad" +
				"22584201dca6947bce88bc5790485ac97427342bc35f887d86d65a089377e247e60baa55e4e8501e2ada5724ac51d6909008033ebc10ac999b9d7f5cc2519f3fe1ea1d9475" +
				"23584200085138ddabf5ca975f5860f91a08e91d6d5f9a76ad4018766a476680b55cd339e8ab6c72b5facdb2a2a50ac25bd086647dd3e2e6e99e84ca2c3609fdf177feb26d"),
			want: &Key{
				Type: KeyTypeEC2,
				ID:   []byte("bilbo.baggins@hobbiton.example"),
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP521,
					KeyLabelEC2X:     mustHexToBytes("0072992cb3ac08ecf3e5c63dedec0d51a8c1f79ef2f82f94f3c737bf5de7986671eac625fe8257bbd0394644caaa3aaf8f27a4585fbbcad0f2457620085e5c8f42ad"),
					KeyLabelEC2Y:     mustHexToBytes("01dca6947bce88bc5790485ac97427342bc35f887d86d65a089377e247e60baa55e4e8501e2ada5724ac51d6909008033ebc10ac999b9d7f5cc2519f3fe1ea1d9475"),
					KeyLabelEC2D:     mustHexToBytes("00085138ddabf5ca975f5860f91a08e91d6d5f9a76ad4018766a476680b55cd339e8ab6c72b5facdb2a2a50ac25bd086647dd3e2e6e99e84ca2c3609fdf177feb26d"),
				},
			},
		}, {
			name: "Symmetric",
			data: mustHexToBytes("a3" +
				"0104" +
				"024a6f75722d736563726574" +
				"205820849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188"),
			want: &Key{
				Type: KeyTypeSymmetric,
				ID:   []byte("our-secret"),
				Params: map[any]any{
					KeyLabelSymmetricK: mustHexToBytes("849b57219dae48de646d07dbb533566e976686457c1491be3a76dcea6c427188"),
				},
			},
		},
		// RFC9964 Figure 6: ML_DSA_44
		{
			name: "AKP ML_DSA_44",
			data: mustHexToBytes(
				"a5025820b8969ab4b37da9f0684e42647eb8a0be8b5b661ebf5d76f0583bf5" +
					"b8d3a8059a010703382f20590520ba71f9f64e11baeb58fa9c6fbb6e14e61f18643dab49" +
					"5b47539a9166ca0198131c44f826bbd56e34e55db5e5e2d733485e39ea260fc6000c5ea4" +
					"ba80d3455cde53b46f34482aedfd5450fc2e1ba4f25d15f9c144242fb39bb52287189030" +
					"c50498e1717b7c758b190a6748ea9aa3f7acaaf2c7cb526ed717c9f79aeb84214fa5cd8d" +
					"ed92a0c3fa1558810f12c7050a367708d196cd24e5af974904aed8e4ce8872e8696b0b7b" +
					"ca50e452cd7d30ea9a4adac0311d672c6bde8496240b07431463708895cd9bafc31632d7" +
					"397649388fdafcbf7d305a3de9a495eca7433a8f83ba0f0b25c413c6e39c96eb7d691b34" +
					"d37ce37f1eead1cf217e25ef34eecf3f7c60f84b8edfdde8405d4f832576c61ef98e0a2f" +
					"28da187700953924f686b94614705bcf53d33fedd4348edddbdf28b5065e1f20775043e8" +
					"5cf931f829179363a1a7e7404a838ec00086b0976386fe637c98244757e3f769ddd44674" +
					"71bfad670f9a05f8246ee50a7b1eaf87fc4069c3ae2aa2033258117792f0bcd49e083fd1" +
					"bc7496abff29cc94e4868b21214ed316525399a610fbdd4a80e7c80715f29578e2a84bb4" +
					"0bdddbd9f47a11b6e7da118a1b658d359e8aef55eb46b5376b5b655979984a922beebfc5" +
					"9bcd600d5309dccd72dbf0787db8ba757b537c1eafd5c0f50ea4bc9583549e2829a42c28" +
					"cac248c96d78124c47159b18aedd754aba17b19d430fb78f633ea9d26f54a9bd50f8d8f6" +
					"b73594f828976e7ea09c53bbb9f11a56c9507fb89b9a5ebc037a37267a95f85b8d64ca97" +
					"192b10a66f417b3f61fe9ca57130a48fd925eae2ab5502d571c8a51903c1d398f4c1f76a" +
					"7e11743976afdbc697f23094a3cd761ff9685de32e09fb3c28add453490300bc7c89dc01" +
					"780096071722945775f264e1b0623bcf4619c712c838761205d87691b75ef360196cbb9e" +
					"9b92a0d4c4ed62326e5024d77510b8ee2c7426cc22eae209dc9f13bde6bf08f5e7181bd3" +
					"b459450b451a51539a715c21d67dd330eb5970db00d9edbfb2822b036fa13bafeb86d8dc" +
					"78866e3f8d43e53d78cca5595a6faf886b5dc112f1cf4adcfa875800d90b48883af97316" +
					"fe1506873fc157e570eacbfd222868d14234101966afb6bf9940829253a953ada89fc756" +
					"b6a849f70acb9838e69faa50bba75e3e89c2adb57e86d088ab9b04a28e670709172243ec" +
					"5e0008a5ceaf3f8722f487302596ffd755ad1b82a49c34b3469515b46aa290cd86ee38ea" +
					"7a9be3f103610335b531cca333ddfe32b14510f4b07ef95fc6684e8c454a92c10dbb5d59" +
					"c7a7c63fb305fe881967d99e669eb632840582560bb403431d40f75a4954908482278292" +
					"821f4ea91e42e78fa48caee3c836146dcfd738d117e92e9a15137d28e8e6a4b4622650cb" +
					"413504cb3a335d44beec5746c1c294b1e8cb99cb608d928f8ce3563632c521f23d13c61a" +
					"8f61c01df8c96c7360db4f3c68aa5d2fdd342a62ff3459c116389421ab43e8584c45882b" +
					"50e6e4e96db6f0b8fde890d5dbfadcd88690b449e64240ddb2023747f308363e301aa777" +
					"57169fc6150628d5920b5aa1ab1c8cbf44cb00e025d7879d72b479e3af5311c785725590" +
					"da9c89b9fc3b8450769554eb44d203eba2bbaef9cad2237011c2ea44eff00f299a48ffe2" +
					"8ca93ddf85f76608242ef8d6cc24610a1e2078fcac4f9385c314905ecaa82e553916d94d" +
					"1a7c1ec652aa08897083daa2ebb1775fbc471ae27777d7904ea9f1b92bcac3d8a3158426" +
					"087b645b1108f0d65fec93789c053743ca14fd63d05e98b652df2b9c2ff9ce05f1940703" +
					"ffb273f80e0e2732eca9960d981b4cfd3b7bb8045b3c3830546b9dd8db0d215820000000" +
					"0000000000000000000000000000000000000000000000000000000000"),
			want: &Key{
				Type:      KeyTypeAKP,
				Algorithm: AlgorithmMLDSA44,
				ID:        mustHexToBytes("b8969ab4b37da9f0684e42647eb8a0be8b5b661ebf5d76f0583bf5b8d3a8059a"),
				Params: map[any]any{
					KeyLabelAKPPub: mustHexToBytes(
						"ba71f9f64e11baeb58fa9c6fbb6e14e61f18643dab495b47539" +
							"a9166ca0198131c44f826bbd56e34e55db5e5e2d733485e39ea260fc6000c5ea4ba80d34" +
							"55cde53b46f34482aedfd5450fc2e1ba4f25d15f9c144242fb39bb52287189030c50498e" +
							"1717b7c758b190a6748ea9aa3f7acaaf2c7cb526ed717c9f79aeb84214fa5cd8ded92a0c" +
							"3fa1558810f12c7050a367708d196cd24e5af974904aed8e4ce8872e8696b0b7bca50e45" +
							"2cd7d30ea9a4adac0311d672c6bde8496240b07431463708895cd9bafc31632d73976493" +
							"88fdafcbf7d305a3de9a495eca7433a8f83ba0f0b25c413c6e39c96eb7d691b34d37ce37" +
							"f1eead1cf217e25ef34eecf3f7c60f84b8edfdde8405d4f832576c61ef98e0a2f28da187" +
							"700953924f686b94614705bcf53d33fedd4348edddbdf28b5065e1f20775043e85cf931f" +
							"829179363a1a7e7404a838ec00086b0976386fe637c98244757e3f769ddd4467471bfad6" +
							"70f9a05f8246ee50a7b1eaf87fc4069c3ae2aa2033258117792f0bcd49e083fd1bc7496a" +
							"bff29cc94e4868b21214ed316525399a610fbdd4a80e7c80715f29578e2a84bb40bdddbd" +
							"9f47a11b6e7da118a1b658d359e8aef55eb46b5376b5b655979984a922beebfc59bcd600" +
							"d5309dccd72dbf0787db8ba757b537c1eafd5c0f50ea4bc9583549e2829a42c28cac248c" +
							"96d78124c47159b18aedd754aba17b19d430fb78f633ea9d26f54a9bd50f8d8f6b73594f" +
							"828976e7ea09c53bbb9f11a56c9507fb89b9a5ebc037a37267a95f85b8d64ca97192b10a" +
							"66f417b3f61fe9ca57130a48fd925eae2ab5502d571c8a51903c1d398f4c1f76a7e11743" +
							"976afdbc697f23094a3cd761ff9685de32e09fb3c28add453490300bc7c89dc017800960" +
							"71722945775f264e1b0623bcf4619c712c838761205d87691b75ef360196cbb9e9b92a0d" +
							"4c4ed62326e5024d77510b8ee2c7426cc22eae209dc9f13bde6bf08f5e7181bd3b459450" +
							"b451a51539a715c21d67dd330eb5970db00d9edbfb2822b036fa13bafeb86d8dc78866e3" +
							"f8d43e53d78cca5595a6faf886b5dc112f1cf4adcfa875800d90b48883af97316fe15068" +
							"73fc157e570eacbfd222868d14234101966afb6bf9940829253a953ada89fc756b6a849f" +
							"70acb9838e69faa50bba75e3e89c2adb57e86d088ab9b04a28e670709172243ec5e0008a" +
							"5ceaf3f8722f487302596ffd755ad1b82a49c34b3469515b46aa290cd86ee38ea7a9be3f" +
							"103610335b531cca333ddfe32b14510f4b07ef95fc6684e8c454a92c10dbb5d59c7a7c63" +
							"fb305fe881967d99e669eb632840582560bb403431d40f75a4954908482278292821f4ea" +
							"91e42e78fa48caee3c836146dcfd738d117e92e9a15137d28e8e6a4b4622650cb413504c" +
							"b3a335d44beec5746c1c294b1e8cb99cb608d928f8ce3563632c521f23d13c61a8f61c01" +
							"df8c96c7360db4f3c68aa5d2fdd342a62ff3459c116389421ab43e8584c45882b50e6e4e" +
							"96db6f0b8fde890d5dbfadcd88690b449e64240ddb2023747f308363e301aa77757169fc" +
							"6150628d5920b5aa1ab1c8cbf44cb00e025d7879d72b479e3af5311c785725590da9c89b" +
							"9fc3b8450769554eb44d203eba2bbaef9cad2237011c2ea44eff00f299a48ffe28ca93dd" +
							"f85f76608242ef8d6cc24610a1e2078fcac4f9385c314905ecaa82e553916d94d1a7c1ec" +
							"652aa08897083daa2ebb1775fbc471ae27777d7904ea9f1b92bcac3d8a3158426087b645" +
							"b1108f0d65fec93789c053743ca14fd63d05e98b652df2b9c2ff9ce05f1940703ffb273f" +
							"80e0e2732eca9960d981b4cfd3b7bb8045b3c3830546b9dd8db0d"),
					KeyLabelAKPPriv: mustHexToBytes("0000000000000000000000000000000000000000000000000000000000000000"),
				},
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := new(Key)
			err := got.UnmarshalCBOR(tt.data)
			if (err != nil && err.Error() != tt.wantErr) || (err == nil && tt.wantErr != "") {
				t.Errorf("Key.UnmarshalCBOR() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if err == nil && !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Key.UnmarshalCBOR() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestKey_validateAlgorithm(t *testing.T) {
	ec2 := func(crv Curve, alg Algorithm) *Key {
		return &Key{Type: KeyTypeEC2, Algorithm: alg, Params: map[any]any{KeyLabelEC2Curve: crv}}
	}
	okp := func(crv Curve, alg Algorithm) *Key {
		return &Key{Type: KeyTypeOKP, Algorithm: alg, Params: map[any]any{KeyLabelOKPCurve: crv}}
	}
	akp := func(alg Algorithm) *Key {
		return &Key{Type: KeyTypeAKP, Algorithm: alg}
	}

	tests := []struct {
		name    string
		k       *Key
		wantErr string
	}{
		{"P-256 ES256", ec2(CurveP256, AlgorithmES256), ""},
		{"P-384 ES384", ec2(CurveP384, AlgorithmES384), ""},
		{"P-521 ES512", ec2(CurveP521, AlgorithmES512), ""},
		{"P-256 ECDH-ES + HKDF-256", ec2(CurveP256, AlgorithmECDHESHKDF256), ""},
		{"P-384 ECDH-SS + A128KW", ec2(CurveP384, AlgorithmECDHSSA128KW), ""},
		{"P-521 ECDH-ES + A256KW", ec2(CurveP521, AlgorithmECDHESA256KW), ""},
		{"X25519 ECDH-SS + HKDF-512", okp(CurveX25519, AlgorithmECDHSSHKDF512), ""},
		{"X448 ECDH-ES + A192KW", okp(CurveX448, AlgorithmECDHESA192KW), ""},
		{"Ed25519 EdDSA", okp(CurveEd25519, AlgorithmEdDSA), ""},
		{"Ed448 EdDSA", okp(CurveEd448, AlgorithmEdDSA), ""},
		{"ML-DSA-44", akp(AlgorithmMLDSA44), ""},
		{"ML-DSA-65", akp(AlgorithmMLDSA65), ""},
		{"ML-DSA-87", akp(AlgorithmMLDSA87), ""},

		{
			"P-256 ES384", ec2(CurveP256, AlgorithmES384),
			`algorithm "ES384" not supported for curve "P-256"`,
		}, {
			"P-256 PS256", ec2(CurveP256, AlgorithmPS256),
			`algorithm "PS256" not supported for curve "P-256"`,
		}, {
			"P-256 unknown algorithm", ec2(CurveP256, Algorithm(-65535)),
			`algorithm "Algorithm(-65535)" not supported for curve "P-256"`,
		}, {
			"EC2 unknown curve", ec2(Curve(100), AlgorithmES256),
			`algorithm "ES256" not supported for curve "unknown curve value 100"`,
		}, {
			"X25519 EdDSA", okp(CurveX25519, AlgorithmEdDSA),
			`algorithm "EdDSA" not supported for curve "X25519"`,
		}, {
			"Ed25519 ECDH-ES + A256KW", okp(CurveEd25519, AlgorithmECDHESA256KW),
			`algorithm "ECDH-ES + A256KW" not supported for curve "Ed25519"`,
		}, {
			"Symmetric", &Key{Type: KeyTypeSymmetric, Algorithm: AlgorithmECDHESA256KW},
			`algorithm "ECDH-ES + A256KW" not supported for key type "Symmetric"`,
		},
		{"AKP ES256", akp(AlgorithmES256), `algorithm "ES256" not supported for AKP key type`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.k.validateAlgorithm()
			if (err != nil && err.Error() != tt.wantErr) || (err == nil && tt.wantErr != "") {
				t.Errorf("Key.validateAlgorithm() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestKey_ECDHAlgorithm(t *testing.T) {
	x25519 := mustHexToBytes("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a")
	tests := []struct {
		name    string
		data    []byte
		want    *Key
		wantErr string
	}{
		{
			name: "EC2 P-256 with ECDH-ES+A256KW",
			data: mustHexToBytes("a6" +
				"0102" + // kty: EC2
				"02457772617031" + // kid: "wrap1"
				"03381e" + // alg: ECDH-ES+A256KW
				"2001" + // crv: P-256
				"21582030a0424cd21c2944838a2d75c92b37e76ea20d9f00893a3b4eee8a3c0aafec3e" + // x
				"225820e04b65e92456d9888b52b379bdfbd51ee869ef1f0fc65b6659695b6cce081723"), // y
			want: &Key{
				Type:      KeyTypeEC2,
				ID:        []byte("wrap1"),
				Algorithm: AlgorithmECDHESA256KW,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
					KeyLabelEC2X:     mustHexToBytes("30a0424cd21c2944838a2d75c92b37e76ea20d9f00893a3b4eee8a3c0aafec3e"),
					KeyLabelEC2Y:     mustHexToBytes("e04b65e92456d9888b52b379bdfbd51ee869ef1f0fc65b6659695b6cce081723"),
				},
			},
			wantErr: `key is not for signing: algorithm "ECDH-ES + A256KW"`,
		}, {
			name: "OKP X25519 with ECDH-ES + HKDF-256",
			data: mustHexToBytes("a4" +
				"0101" + // kty: OKP
				"033818" + // alg: ECDH-ES + HKDF-256
				"2004" + // crv: X25519
				"215820" + hex.EncodeToString(x25519)), // x
			want: &Key{
				Type:      KeyTypeOKP,
				Algorithm: AlgorithmECDHESHKDF256,
				Params: map[any]any{
					KeyLabelOKPCurve: CurveX25519,
					KeyLabelOKPX:     x25519,
				},
			},
			wantErr: `key is not for signing: algorithm "ECDH-ES + HKDF-256"`,
		}, {
			name: "OKP X25519 without alg",
			data: mustHexToBytes("a3" +
				"0101" + // kty: OKP
				"2004" + // crv: X25519
				"215820" + hex.EncodeToString(x25519)), // x
			want: &Key{
				Type: KeyTypeOKP,
				Params: map[any]any{
					KeyLabelOKPCurve: CurveX25519,
					KeyLabelOKPX:     x25519,
				},
			},
			wantErr: `key is not for signing: curve "X25519"`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := new(Key)
			if err := got.UnmarshalCBOR(tt.data); err != nil {
				t.Fatalf("Key.UnmarshalCBOR() error = %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Key.UnmarshalCBOR() = %v, want %v", got, tt.want)
			}

			data, err := got.MarshalCBOR()
			if err != nil {
				t.Fatalf("Key.MarshalCBOR() error = %v", err)
			}
			if !bytes.Equal(data, tt.data) {
				t.Errorf("Key.MarshalCBOR() = %x, want %x", data, tt.data)
			}

			_, err = got.Signer()
			if !errors.Is(err, ErrNotSigningKey) || err.Error() != tt.wantErr {
				t.Errorf("Key.Signer() error = %v, want %v", err, tt.wantErr)
			}
			_, err = got.Verifier()
			if !errors.Is(err, ErrNotSigningKey) || err.Error() != tt.wantErr {
				t.Errorf("Key.Verifier() error = %v, want %v", err, tt.wantErr)
			}
		})
	}
}

func TestKey_MarshalCBOR(t *testing.T) {
	tests := []struct {
		name    string
		key     *Key
		want    []byte
		wantErr string
	}{
		{
			name: "OKP with kty and kid",
			key: &Key{
				Type: KeyTypeOKP,
				ID:   []byte{1, 2, 3},
			},
			want: []byte{
				0xa2,       // map (2)
				0x01, 0x01, // kty: OKP
				0x02, 0x43, 0x01, 0x02, 0x03, // kid: bytes(3)
			},
		}, {
			name: "OKP with only kty",
			key: &Key{
				Type: KeyTypeOKP,
			},
			want: []byte{
				0xa1,       // map (1)
				0x01, 0x01, // kty: OKP
			},
		}, {
			name: "OKP with kty and base_iv",
			key: &Key{
				Type:   KeyTypeOKP,
				BaseIV: []byte{3, 2, 1},
			},
			want: []byte{
				0xa2,       // map (2)
				0x01, 0x01, // kty: OKP
				0x05, 0x43, 0x03, 0x02, 0x01, // base_iv: bytes (3)
			},
		}, {
			name: "OKP with kty and alg",
			key: &Key{
				Type:      KeyTypeOKP,
				Algorithm: AlgorithmEdDSA,
			},
			want: []byte{
				0xa2,       // map (2)
				0x01, 0x01, // kty: OKP
				0x03, 0x27, // alg: EdDSA
			},
		}, {
			name: "OKP with kty and private alg",
			key: &Key{
				Type:      KeyTypeOKP,
				Algorithm: -70_000,
			},
			want: []byte{
				0xa2,       // map (2)
				0x01, 0x01, // kty: OKP
				0x03, 0x3a, 0x00, 0x01, 0x11, 0x6f, // alg: -70000
			},
		}, {
			name: "OKP with kty and key_ops",
			key: &Key{
				Type: KeyTypeOKP,
				ID:   []byte{1, 2, 3},
				Ops:  []KeyOp{KeyOpEncrypt, KeyOpDecrypt, -70_000},
			},
			want: []byte{
				0xa3,       // map (3)
				0x01, 0x01, // kty: OKP
				0x02, 0x43, 0x01, 0x02, 0x03, // kid: bytes(3)
				0x04, 0x83, // key_ops: array (3)
				0x03, 0x04, 0x3a, 0x00, 0x01, 0x11, 0x6f, // -70000
			},
		}, {
			name: "OKP with kty and private int params",
			key: &Key{
				Type: KeyTypeOKP,
				Params: map[any]any{
					0x46: 0x47,
					0x66: 0x67,
				},
			},
			want: []byte{
				0xa3,       // map (3)
				0x01, 0x01, // kty: OKP
				0x18, 0x46, 0x18, 0x47, // 0x46: 0x47 (note canonical ordering)
				0x18, 0x66, 0x18, 0x67, // 0x66: 0x67
			},
		}, {
			name: "OKP with kty and private mixed params",
			key: &Key{
				Type: KeyTypeOKP,
				Params: map[any]any{
					0x1234: 0x47,
					"a":    0x67,
				},
			},
			want: []byte{
				0xa3,       // map (3)
				0x01, 0x01, // kty: OKP
				0x19, 0x12, 0x34, 0x18, 0x47, // 0x1234: 0x47 (note canonical lexicographic ordering)
				0x61, 0x61, 0x18, 0x67, // "a": 0x67
			},
		}, {
			name: "OKP duplicated params",
			key: &Key{
				Type: KeyTypeOKP,
				Params: map[any]any{
					int8(10):  0,
					int32(10): 1,
				},
			},
			wantErr: "duplicate label 10",
		}, {
			name: "OKP with invalid param label",
			key: &Key{
				Type: KeyTypeOKP,
				Params: map[any]any{
					int8(10): 0,
					-3.5:     1,
				},
			},
			wantErr: "invalid label type float64",
		}, {
			name: "OKP",
			key: &Key{
				Type:      KeyTypeOKP,
				Algorithm: AlgorithmEdDSA,
				Ops:       []KeyOp{KeyOpVerify, KeyOpEncrypt},
				Params: map[any]any{
					KeyLabelOKPCurve: CurveEd25519,
					KeyLabelOKPX: []byte{
						0x15, 0x52, 0x2e, 0xf1, 0x57, 0x29, 0xcc, 0xf3,
						0x95, 0x09, 0xea, 0x5c, 0x15, 0xa2, 0x6b, 0xe9,
						0x49, 0xe3, 0x88, 0x07, 0xa5, 0xc2, 0x6e, 0xf9,
						0x28, 0x14, 0x87, 0xef, 0x4a, 0xe6, 0x7b, 0x46,
					},
				},
			},
			want: []byte{
				0xa5,       // map (5)
				0x01, 0x01, // kty: OKP
				0x03, 0x27, //  alg: EdDSA w/ Ed25519
				0x04,       // key ops
				0x82,       // array (2)
				0x02, 0x03, // verify, encrypt
				0x20, 0x06, // curve: Ed25519
				0x21, 0x58, 0x20, //  x-coordinate: bytes(32)
				0x15, 0x52, 0x2e, 0xf1, 0x57, 0x29, 0xcc, 0xf3, // 32-byte value
				0x95, 0x09, 0xea, 0x5c, 0x15, 0xa2, 0x6b, 0xe9,
				0x49, 0xe3, 0x88, 0x07, 0xa5, 0xc2, 0x6e, 0xf9,
				0x28, 0x14, 0x87, 0xef, 0x4a, 0xe6, 0x7b, 0x46,
			},
			wantErr: "",
		}, {
			name: "EC2 with short x and y",
			key: &Key{
				Type:      KeyTypeEC2,
				Algorithm: AlgorithmES256,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
					KeyLabelEC2X:     []byte{0x01},
					KeyLabelEC2Y:     []byte{0x02, 0x03},
				},
			},
			want: []byte{
				0xa5,       // map (4)
				0x01, 0x02, // kty: EC2
				0x03, 0x26, // alg: ES256
				0x20, 0x01, // curve: P256
				0x21, 0x58, 0x20, //  x-coordinate: bytes(32)
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 32-byte value
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
				0x22, 0x58, 0x20, //  y-coordinate: bytes(32)
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // 32-byte value
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
				0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x03,
			},
			wantErr: "",
		}, {
			name: "Symmetric",
			key: &Key{
				Type: KeyTypeSymmetric,
				Params: map[any]any{
					KeyLabelSymmetricK: []byte{
						0x15, 0x52, 0x2e, 0xf1, 0x57, 0x29, 0xcc, 0xf3,
						0x95, 0x09, 0xea, 0x5c, 0x15, 0xa2, 0x6b, 0xe9,
						0x49, 0xe3, 0x88, 0x07, 0xa5, 0xc2, 0x6e, 0xf9,
						0x28, 0x14, 0x87, 0xef, 0x4a, 0xe6, 0x7b, 0x46,
					},
				},
			},
			want: []byte{
				0xa2,       // map (2)
				0x01, 0x04, // kty: Symmetric
				0x20, 0x58, 0x20, //  K: bytes(32)
				0x15, 0x52, 0x2e, 0xf1, 0x57, 0x29, 0xcc, 0xf3, // 32-byte value
				0x95, 0x09, 0xea, 0x5c, 0x15, 0xa2, 0x6b, 0xe9,
				0x49, 0xe3, 0x88, 0x07, 0xa5, 0xc2, 0x6e, 0xf9,
				0x28, 0x14, 0x87, 0xef, 0x4a, 0xe6, 0x7b, 0x46,
			},
			wantErr: "",
		}, {
			name: "unknown key type",
			key:  &Key{Type: 42},
			want: []byte{
				0xa1,             // map (1)
				0x01, 0x18, 0x2a, // kty: 42
			},
			wantErr: "",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.key.MarshalCBOR()
			if (err != nil && err.Error() != tt.wantErr) || (err == nil && tt.wantErr != "") {
				t.Errorf("Key.MarshalCBOR() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if err == nil && !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Key.MarshalCBOR() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNewKeyAKP(t *testing.T) {
	pub, priv := newMLDSA44(t)
	type args struct {
		alg  Algorithm
		pub  []byte
		priv []byte
	}
	tests := []struct {
		name    string
		args    args
		want    *Key
		wantErr string
	}{
		{
			name: "valid", args: args{AlgorithmMLDSA44, pub, priv},
			want: &Key{
				Type:      KeyTypeAKP,
				Algorithm: AlgorithmMLDSA44,
				Params: map[any]any{
					KeyLabelAKPPub:  pub,
					KeyLabelAKPPriv: priv,
				},
			},
			wantErr: "",
		}, {
			name: "invalid alg", args: args{Algorithm(-100), pub, priv},
			want:    nil,
			wantErr: `algorithm "Algorithm(-100)" not supported for AKP key type`,
		}, {
			name: "pub and priv missing", args: args{AlgorithmMLDSA44, nil, nil},
			want:    nil,
			wantErr: "invalid key: required parameters missing",
		}, {
			name: "invalid pub", args: args{AlgorithmMLDSA44, pub[:16], priv},
			want:    nil,
			wantErr: "invalid public key",
		}, {
			name: "invalid priv", args: args{AlgorithmMLDSA44, pub, priv[:31]},
			want:    nil,
			wantErr: "invalid private key",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewKeyAKP(tt.args.alg, tt.args.pub, tt.args.priv)
			if (err != nil && err.Error() != tt.wantErr) || (err == nil && tt.wantErr != "") {
				t.Errorf("NewKeyAKP() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("NewKeyAKP() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNewKeyOKP(t *testing.T) {
	x, d := newEd25519(t)
	type args struct {
		alg Algorithm
		x   []byte
		d   []byte
	}
	tests := []struct {
		name    string
		args    args
		want    *Key
		wantErr string
	}{
		{
			name: "valid", args: args{AlgorithmEdDSA, x, d},
			want: &Key{
				Type:      KeyTypeOKP,
				Algorithm: AlgorithmEdDSA,
				Params: map[any]any{
					KeyLabelOKPCurve: CurveEd25519,
					KeyLabelOKPX:     x,
					KeyLabelOKPD:     d,
				},
			},
			wantErr: "",
		}, {
			name: "invalid alg", args: args{Algorithm(-100), x, d},
			want:    nil,
			wantErr: `unsupported algorithm "Algorithm(-100)"`,
		}, {
			name: "x and d missing", args: args{AlgorithmEdDSA, nil, nil},
			want:    nil,
			wantErr: "invalid key: required parameters missing",
		}, {
			name: "invalid x", args: args{AlgorithmEdDSA, x[:31], d},
			want:    nil,
			wantErr: errCoordSizeMismatch.Error(),
		}, {
			name: "invalid d", args: args{AlgorithmEdDSA, x, d[:31]},
			want:    nil,
			wantErr: errCoordSizeMismatch.Error(),
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewKeyOKP(tt.args.alg, tt.args.x, tt.args.d)
			if (err != nil && err.Error() != tt.wantErr) || (err == nil && tt.wantErr != "") {
				t.Errorf("NewKeyOKP() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("NewKeyOKP() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNewNewKeyEC2(t *testing.T) {
	// newEC2 always return the full size []byte
	ec256x, ec256y, ec256d := newEC2(t, elliptic.P256())
	ec384x, ec384y, ec384d := newEC2(t, elliptic.P384())
	ec521x, ec521y, ec521d := newEC2(t, elliptic.P521())
	type args struct {
		alg Algorithm
		x   []byte
		y   []byte
		d   []byte
	}
	tests := []struct {
		name    string
		args    args
		want    *Key
		wantErr string
	}{
		{
			name: "valid ES256", args: args{AlgorithmES256, ec256x, ec256y, ec256d},
			want: &Key{
				Type:      KeyTypeEC2,
				Algorithm: AlgorithmES256,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
					KeyLabelEC2X:     ec256x,
					KeyLabelEC2Y:     ec256y,
					KeyLabelEC2D:     ec256d,
				},
			},
			wantErr: "",
		}, {
			name: "short x, y and d but valid", args: args{AlgorithmES256, ec256x[:31], ec256y[:31], ec256d[:31]},
			want: &Key{
				Type:      KeyTypeEC2,
				Algorithm: AlgorithmES256,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
					KeyLabelEC2X:     append([]byte{0x00}, ec256x[:31]...),
					KeyLabelEC2Y:     append([]byte{0x00}, ec256y[:31]...),
					KeyLabelEC2D:     append([]byte{0x00}, ec256d[:31]...),
				},
			},
			wantErr: "",
		}, {
			name: "long x", args: args{AlgorithmES256, ec384x, ec256y, ec256d},
			want:    nil,
			wantErr: "invalid key: x coordinate too long for curve P-256",
		}, {
			name: "long y", args: args{AlgorithmES256, ec256x, ec384y, ec256d},
			want:    nil,
			wantErr: "invalid key: y coordinate too long for curve P-256",
		}, {
			name: "long d", args: args{AlgorithmES256, ec256x, ec256y, ec384d},
			want:    nil,
			wantErr: "invalid key: d coordinate too long for curve P-256",
		}, {
			name: "valid ES384", args: args{AlgorithmES384, ec384x, ec384y, ec384d},
			want: &Key{
				Type:      KeyTypeEC2,
				Algorithm: AlgorithmES384,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP384,
					KeyLabelEC2X:     ec384x,
					KeyLabelEC2Y:     ec384y,
					KeyLabelEC2D:     ec384d,
				},
			},
			wantErr: "",
		}, {
			name: "valid ES521", args: args{AlgorithmES512, ec521x, ec521y, ec521d},
			want: &Key{
				Type:      KeyTypeEC2,
				Algorithm: AlgorithmES512,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP521,
					KeyLabelEC2X:     ec521x,
					KeyLabelEC2Y:     ec521y,
					KeyLabelEC2D:     ec521d,
				},
			},
			wantErr: "",
		}, {
			name: "invalid alg", args: args{Algorithm(-100), ec256x, ec256y, ec256d},
			want:    nil,
			wantErr: `unsupported algorithm "Algorithm(-100)"`,
		}, {
			name: "x, y and d missing", args: args{AlgorithmES512, nil, nil, nil},
			want:    nil,
			wantErr: "invalid key: required parameters missing",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewKeyEC2(tt.args.alg, tt.args.x, tt.args.y, tt.args.d)
			if (err != nil && err.Error() != tt.wantErr) || (err == nil && tt.wantErr != "") {
				t.Errorf("NewKeyEC2() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("NewKeyEC2() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNewKeySymmetric(t *testing.T) {
	type args struct {
		k []byte
	}
	tests := []struct {
		name string
		args args
		want *Key
	}{
		{"valid", args{[]byte{1, 2, 3}}, &Key{
			Type: KeyTypeSymmetric,
			Params: map[any]any{
				KeyLabelSymmetricK: []byte{1, 2, 3},
			},
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := NewKeySymmetric(tt.args.k); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("NewKeySymmetric() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestKey_SignRoundtrip(t *testing.T) {
	tests := []struct {
		name   string
		newKey func() (crypto.PrivateKey, error)
	}{
		{
			"P-256", func() (crypto.PrivateKey, error) {
				return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			},
		}, {
			"P-384", func() (crypto.PrivateKey, error) {
				return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
			},
		}, {
			"P-521", func() (crypto.PrivateKey, error) {
				return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
			},
		}, {
			"Ed25519", func() (crypto.PrivateKey, error) {
				_, priv, err := ed25519.GenerateKey(rand.Reader)
				return priv, err
			},
		}, {
			"ML-DSA-44", func() (crypto.PrivateKey, error) {
				return mldsa.GenerateKey(mldsa.MLDSA44())
			},
		}, {
			"ML-DSA-65", func() (crypto.PrivateKey, error) {
				return mldsa.GenerateKey(mldsa.MLDSA65())
			},
		}, {
			"ML-DSA-87", func() (crypto.PrivateKey, error) {
				return mldsa.GenerateKey(mldsa.MLDSA87())
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			priv, err := tt.newKey()
			if err != nil {
				t.Fatal(err)
			}
			key, err := NewKeyFromPrivate(priv)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := key.Signer()
			if err != nil {
				t.Fatal(err)
			}
			message := []byte("foo bar")
			sig, err := signer.Sign(rand.Reader, message)
			if err != nil {
				t.Fatal(err)
			}
			verifier, err := key.Verifier()
			if err != nil {
				t.Fatal(err)
			}
			err = verifier.Verify(message, sig)
			if err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestKey_AlgorithmOrDefault(t *testing.T) {
	tests := []struct {
		name    string
		k       *Key
		want    Algorithm
		wantErr string
	}{
		{
			"custom",
			&Key{Algorithm: -1000},
			-1000,
			"",
		},
		{
			"OKP-Ed25519",
			&Key{
				Type: KeyTypeOKP,
				Params: map[any]any{
					KeyLabelOKPCurve: CurveEd25519,
				},
			},
			AlgorithmEdDSA,
			"",
		},
		{
			"OKP-P256",
			&Key{
				Type: KeyTypeOKP,
				Params: map[any]any{
					KeyLabelOKPCurve: CurveP256,
				},
			},
			AlgorithmReserved,
			`unsupported curve "P-256" for key type OKP`,
		},
		{
			"EC2-P256",
			&Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
				},
			},
			AlgorithmES256,
			"",
		},
		{
			"EC2-P384",
			&Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP384,
				},
			},
			AlgorithmES384,
			"",
		},
		{
			"EC2-P521",
			&Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP521,
				},
			},
			AlgorithmES512,
			"",
		},
		{
			"EC2-Ed25519",
			&Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveEd25519,
				},
			},
			AlgorithmReserved,
			`unsupported curve "Ed25519" for key type EC2`,
		},
		{
			"AKP-ML-DSA-44",
			&Key{
				Type:      KeyTypeAKP,
				Algorithm: AlgorithmMLDSA44,
			},
			AlgorithmMLDSA44,
			"",
		},
		{
			"AKP-ML-DSA no alg",
			&Key{
				Type: KeyTypeAKP,
			},
			AlgorithmReserved,
			`unsupported algorithm "Reserved" for key type AKP`,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.k.AlgorithmOrDefault()
			if (err != nil && err.Error() != tt.wantErr) || (err == nil && tt.wantErr != "") {
				t.Errorf("Key.AlgorithmOrDefault() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Key.AlgorithmOrDefault() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNewKeyFromPrivate(t *testing.T) {
	x, y, d := newEC2(t, elliptic.P256())
	okpx, okpd := newEd25519(t)
	mldsaPub, mldsaPriv := newMLDSA44(t)
	tests := []struct {
		name    string
		k       crypto.PrivateKey
		want    *Key
		wantErr string
	}{
		{
			"ecdsa", mustECDSAPrivateKey(t, elliptic.P256(), d), &Key{
				Algorithm: AlgorithmES256,
				Type:      KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
					KeyLabelEC2X:     x,
					KeyLabelEC2Y:     y,
					KeyLabelEC2D:     d,
				},
			},
			"",
		},
		{
			"ecdsa invalid", &ecdsa.PrivateKey{},
			nil,
			"unsupported curve: <nil>",
		},
		{
			"ed25519", ed25519.PrivateKey(append(okpd, okpx...)),
			&Key{
				Algorithm: AlgorithmEdDSA, Type: KeyTypeOKP,
				Params: map[any]any{
					KeyLabelOKPCurve: CurveEd25519,
					KeyLabelOKPX:     okpx,
					KeyLabelOKPD:     okpd,
				}},
			"",
		},
		{
			"invalid key", ed25519.PublicKey{1, 2, 3},
			nil,
			ErrInvalidPrivKey.Error(),
		},
		{
			"ML-DSA-44", mustMLDSAPrivateKey(t, mldsa.MLDSA44(), mldsaPriv),
			&Key{
				Algorithm: AlgorithmMLDSA44, Type: KeyTypeAKP,
				Params: map[any]any{
					KeyLabelAKPPub:  mldsaPub,
					KeyLabelAKPPriv: mldsaPriv,
				}},
			"",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewKeyFromPrivate(tt.k)
			if (err != nil && err.Error() != tt.wantErr) || (err == nil && tt.wantErr != "") {
				t.Errorf("NewKeyFromPrivate() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("NewKeyFromPrivate() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestNewKeyFromPublic(t *testing.T) {
	ecx, ecy, _ := newEC2(t, elliptic.P256())
	okpx, _ := newEd25519(t)
	mldsaPub, _ := newMLDSA44(t)
	tests := []struct {
		name    string
		k       crypto.PublicKey
		want    *Key
		wantErr string
	}{
		{
			"ecdsa", mustECDSAPublicKey(t, elliptic.P256(), ecx, ecy),
			&Key{
				Algorithm: AlgorithmES256,
				Type:      KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
					KeyLabelEC2X:     ecx,
					KeyLabelEC2Y:     ecy,
				},
			},
			"",
		},
		{
			"ecdsa invalid", &ecdsa.PublicKey{},
			nil,
			"unsupported curve: <nil>",
		},
		{
			"ed25519", ed25519.PublicKey(okpx),
			&Key{
				Algorithm: AlgorithmEdDSA,
				Type:      KeyTypeOKP,
				Params: map[any]any{
					KeyLabelOKPCurve: CurveEd25519,
					KeyLabelOKPX:     okpx,
				},
			},
			"",
		},
		{
			"invalid key", ed25519.PrivateKey{1, 2, 3, 1, 2, 3},
			nil,
			ErrInvalidPubKey.Error(),
		},
		{
			"ML-DSA-44", mustMLDSAPublicKey(t, mldsa.MLDSA44(), mldsaPub),
			&Key{
				Algorithm: AlgorithmMLDSA44, Type: KeyTypeAKP,
				Params: map[any]any{
					KeyLabelAKPPub: mldsaPub,
				}},
			"",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewKeyFromPublic(tt.k)
			if (err != nil && err.Error() != tt.wantErr) || (err == nil && tt.wantErr != "") {
				t.Errorf("NewKeyFromPublic() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("NewKeyFromPublic() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestKey_Signer(t *testing.T) {
	x, d := newEd25519(t)
	mldsaPub, mldsaPriv := newMLDSA44(t)
	tests := []struct {
		name    string
		k       *Key
		wantAlg Algorithm
		wantErr string
	}{
		{
			"without algorithm", &Key{
				Type: KeyTypeOKP,
				Ops:  []KeyOp{KeyOpSign},
				Params: map[any]any{
					KeyLabelOKPCurve: CurveEd25519,
					KeyLabelOKPX:     x,
					KeyLabelOKPD:     d,
				},
			},
			AlgorithmEdDSA,
			"",
		},
		{
			"without key_ops", &Key{
				Type:      KeyTypeOKP,
				Algorithm: AlgorithmEdDSA,
				Params: map[any]any{
					KeyLabelOKPCurve: CurveEd25519,
					KeyLabelOKPX:     x,
					KeyLabelOKPD:     d,
				},
			},
			AlgorithmEdDSA,
			"",
		},
		{
			"invalid algorithm", &Key{
				Type: KeyTypeOKP,
				Params: map[any]any{
					KeyLabelOKPCurve: CurveP256,
					KeyLabelOKPX:     x,
					KeyLabelOKPD:     d,
				},
			},
			AlgorithmReserved,
			"invalid key: curve not supported for the given key type",
		},
		{
			"can't sign", &Key{
				Type: KeyTypeOKP,
				Ops:  []KeyOp{KeyOpVerify},
				Params: map[any]any{
					KeyLabelOKPCurve: CurveEd25519,
					KeyLabelOKPX:     x,
					KeyLabelOKPD:     d,
				},
			},
			AlgorithmReserved,
			ErrOpNotSupported.Error(),
		},
		{
			"unsupported key", &Key{
				Type: KeyTypeSymmetric,
				Ops:  []KeyOp{KeyOpSign},
				Params: map[any]any{
					KeyLabelSymmetricK: d,
				},
			},
			AlgorithmReserved,
			`unexpected key type "Symmetric"`,
		},
		{
			"MLDSA", &Key{
				Type:      KeyTypeAKP,
				Algorithm: AlgorithmMLDSA44,
				Params: map[any]any{
					KeyLabelAKPPub:  mldsaPub,
					KeyLabelAKPPriv: mldsaPriv,
				},
			},
			AlgorithmMLDSA44,
			"",
		},
		{
			"AKP no algorithm", &Key{
				Type: KeyTypeAKP,
				Params: map[any]any{
					KeyLabelAKPPub:  mldsaPub,
					KeyLabelAKPPriv: mldsaPriv,
				},
			},
			AlgorithmMLDSA44,
			"invalid algorithm",
		},
		{
			"AKP only pub", &Key{
				Type:      KeyTypeAKP,
				Algorithm: AlgorithmMLDSA44,
				Params: map[any]any{
					KeyLabelAKPPub: mldsaPub,
				},
			},
			AlgorithmMLDSA44,
			"not a private key",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := tt.k.Signer()
			if (err != nil && err.Error() != tt.wantErr) || (err == nil && tt.wantErr != "") {
				t.Errorf("Key.Signer() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if err == nil {
				if got := v.Algorithm(); got != tt.wantAlg {
					t.Errorf("Key.Signer().Algorithm() = %v, want %v", got, tt.wantAlg)
				}
			}
		})
	}
}

func TestKey_Verifier(t *testing.T) {
	x, _ := newEd25519(t)
	mldsaPub, mldsaPriv := newMLDSA44(t)

	tests := []struct {
		name    string
		k       *Key
		wantAlg Algorithm
		wantErr string
	}{
		{
			"without algorithm", &Key{
				Type: KeyTypeOKP,
				Ops:  []KeyOp{KeyOpVerify},
				Params: map[any]any{
					KeyLabelOKPCurve: CurveEd25519,
					KeyLabelOKPX:     x,
				},
			},
			AlgorithmEdDSA,
			"",
		},
		{
			"without key_ops", &Key{
				Type:      KeyTypeOKP,
				Algorithm: AlgorithmEdDSA,
				Params: map[any]any{
					KeyLabelOKPCurve: CurveEd25519,
					KeyLabelOKPX:     x,
				},
			},
			AlgorithmEdDSA,
			"",
		},
		{
			"invalid algorithm", &Key{
				Type: KeyTypeOKP,
				Params: map[any]any{
					KeyLabelOKPCurve: CurveP256,
					KeyLabelOKPX:     x,
				},
			},
			AlgorithmReserved,
			"invalid key: curve not supported for the given key type",
		},
		{
			"can't verify", &Key{
				Type: KeyTypeOKP,
				Ops:  []KeyOp{KeyOpSign},
				Params: map[any]any{
					KeyLabelOKPCurve: CurveEd25519,
					KeyLabelOKPX:     x,
				},
			},
			AlgorithmReserved,
			ErrOpNotSupported.Error(),
		},
		{
			"unsupported key", &Key{
				Type: KeyTypeSymmetric,
				Ops:  []KeyOp{KeyOpVerify},
				Params: map[any]any{
					KeyLabelSymmetricK: x,
				},
			},
			AlgorithmReserved,
			`unexpected key type "Symmetric"`,
		},
		{
			"MLDSA", &Key{
				Type:      KeyTypeAKP,
				Algorithm: AlgorithmMLDSA44,
				Params: map[any]any{
					KeyLabelAKPPub:  mldsaPub,
					KeyLabelAKPPriv: mldsaPriv,
				},
			},
			AlgorithmMLDSA44,
			"",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			v, err := tt.k.Verifier()
			if (err != nil && err.Error() != tt.wantErr) || (err == nil && tt.wantErr != "") {
				t.Errorf("Key.Verifier() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if err == nil {
				if got := v.Algorithm(); got != tt.wantAlg {
					t.Errorf("Key.Verifier().Algorithm() = %v, want %v", got, tt.wantAlg)
				}
			}
		})
	}
}

func TestKey_PrivateKey(t *testing.T) {
	ec256x, ec256y, ec256d := newEC2(t, elliptic.P256())
	ec384x, ec384y, ec384d := newEC2(t, elliptic.P384())
	ec521x, ec521y, ec521d := newEC2(t, elliptic.P521())
	mldsaPub, mldsaPriv := newMLDSA44(t)

	okpx, okpd := newEd25519(t)
	tests := []struct {
		name    string
		k       *Key
		want    crypto.PrivateKey
		wantErr string
	}{
		{
			"CurveEd25519", &Key{
				Type: KeyTypeOKP,
				Params: map[any]any{
					KeyLabelOKPCurve: CurveEd25519,
					KeyLabelOKPX:     okpx,
					KeyLabelOKPD:     okpd,
				},
			},
			ed25519.PrivateKey(append(okpd, okpx...)),
			"",
		}, {
			"CurveEd25519 missing x", &Key{
				Type: KeyTypeOKP,
				Params: map[any]any{
					KeyLabelOKPCurve: CurveEd25519,
					KeyLabelOKPD:     okpd,
				},
			},
			ed25519.PrivateKey(append(okpd, okpx...)),
			"",
		}, {
			"CurveP256", &Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
					KeyLabelEC2X:     ec256x,
					KeyLabelEC2Y:     ec256y,
					KeyLabelEC2D:     ec256d,
				},
			},
			mustECDSAPrivateKey(t, elliptic.P256(), ec256d),
			"",
		}, {
			"CurveP256 compressed x", &Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
					KeyLabelEC2X:     append([]byte{0x02}, ec256x...),
					KeyLabelEC2D:     ec256d,
				},
			},
			nil,
			"invalid public key: compressed point not supported",
		}, {
			"CurveP256 missing x and y", &Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
					KeyLabelEC2D:     ec256d,
				},
			},
			nil,
			"invalid private key: EC2 public coordinates x and y are required",
		}, {
			"CurveP384", &Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP384,
					KeyLabelEC2X:     ec384x,
					KeyLabelEC2Y:     ec384y,
					KeyLabelEC2D:     ec384d,
				},
			},
			mustECDSAPrivateKey(t, elliptic.P384(), ec384d),
			"",
		}, {
			"CurveP521", &Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP521,
					KeyLabelEC2X:     ec521x,
					KeyLabelEC2Y:     ec521y,
					KeyLabelEC2D:     ec521d,
				},
			},
			mustECDSAPrivateKey(t, elliptic.P521(), ec521d),
			"",
		}, {
			"unknown key type", &Key{
				Type: KeyType(42),
			},
			nil,
			`unexpected key type "unknown key type value 42"`,
		}, {
			"OKP unknown curve", &Key{
				Type: KeyTypeOKP,
				Params: map[any]any{
					KeyLabelOKPCurve: 70,
					KeyLabelOKPX:     okpx,
					KeyLabelOKPD:     okpd,
				},
			},
			nil,
			`unsupported curve "unknown curve value 70" for key type OKP`,
		}, {
			"OKP missing d", &Key{
				Type: KeyTypeOKP,
				Params: map[any]any{
					KeyLabelOKPCurve: CurveEd25519,
					KeyLabelOKPX:     okpx,
				},
			},
			nil,
			ErrNotPrivKey.Error(),
		}, {
			"OKP incorrect x size", &Key{
				Type: KeyTypeOKP,
				Params: map[any]any{
					KeyLabelOKPCurve: CurveEd25519,
					KeyLabelOKPX:     make([]byte, 10),
					KeyLabelOKPD:     okpd,
				},
			},
			nil,
			errCoordSizeMismatch.Error(),
		}, {
			"OKP incorrect d size", &Key{
				Type: KeyTypeOKP,
				Params: map[any]any{
					KeyLabelOKPCurve: CurveEd25519,
					KeyLabelOKPX:     okpx,
					KeyLabelOKPD:     make([]byte, 5),
				},
			},
			nil,
			errCoordSizeMismatch.Error(),
		}, {
			"EC2 missing D", &Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
					KeyLabelEC2X:     ec256x,
					KeyLabelEC2Y:     ec256y,
				},
			},
			nil,
			ErrNotPrivKey.Error(),
		}, {
			"EC2 unknown curve", &Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: 70,
					KeyLabelEC2X:     ec256x,
					KeyLabelEC2Y:     ec256y,
					KeyLabelEC2D:     ec256d,
				},
			},
			nil,
			`unsupported curve "unknown curve value 70" for key type EC2`,
		}, {
			"EC2 incorrect x size", &Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
					KeyLabelEC2X:     ec384x,
					KeyLabelEC2Y:     ec256y,
					KeyLabelEC2D:     ec256d,
				},
			},
			nil,
			errCoordSizeMismatch.Error(),
		}, {
			"EC2 incorrect y size", &Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
					KeyLabelEC2X:     ec256x,
					KeyLabelEC2Y:     ec384y,
					KeyLabelEC2D:     ec256d,
				},
			},
			nil,
			errCoordSizeMismatch.Error(),
		}, {
			"EC2 incorrect d size", &Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
					KeyLabelEC2X:     ec256x,
					KeyLabelEC2Y:     ec256y,
					KeyLabelEC2D:     ec384d,
				},
			},
			nil,
			errCoordSizeMismatch.Error(),
		}, {
			"ML-DSA-44", &Key{
				Type:      KeyTypeAKP,
				Algorithm: AlgorithmMLDSA44,
				Params: map[any]any{
					KeyLabelAKPPub:  mldsaPub,
					KeyLabelAKPPriv: mldsaPriv,
				},
			},
			mustMLDSAPrivateKey(t, mldsa.MLDSA44(), mldsaPriv), "",
		}, {
			"ML-DSA-44 missing pub", &Key{
				Type:      KeyTypeAKP,
				Algorithm: AlgorithmMLDSA44,
				Params: map[any]any{
					KeyLabelAKPPriv: mldsaPriv,
				},
			},
			nil, "invalid key: required parameters missing",
		}, {
			"ML-DSA-44 wrong priv size", &Key{
				Type:      KeyTypeAKP,
				Algorithm: AlgorithmMLDSA44,
				Params: map[any]any{
					KeyLabelAKPPub:  mldsaPub,
					KeyLabelAKPPriv: mldsaPriv[:24],
				},
			},
			nil, "invalid private key",
		}, {
			"ML-DSA-44 wrong algorithm", &Key{
				Type:      KeyTypeAKP,
				Algorithm: AlgorithmMLDSA65,
				Params: map[any]any{
					KeyLabelAKPPub:  mldsaPub,
					KeyLabelAKPPriv: mldsaPriv,
				},
			},
			nil, "invalid public key",
		},
		{
			"ML-DSA-44 wrong pub", &Key{
				Type:      KeyTypeAKP,
				Algorithm: AlgorithmMLDSA44,
				Params: map[any]any{
					KeyLabelAKPPub:  make([]byte, mldsa.MLDSA44PublicKeySize),
					KeyLabelAKPPriv: mldsaPriv,
				},
			},
			nil, "invalid private key: ML-DSA private seed and public key do not match",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.k.PrivateKey()
			if (err != nil && err.Error() != tt.wantErr) || (err == nil && tt.wantErr != "") {
				t.Errorf("Key.PrivateKey() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Key.PrivateKey() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestKey_PublicKey(t *testing.T) {
	ec256x, ec256y, _ := newEC2(t, elliptic.P256())
	ec384x, ec384y, _ := newEC2(t, elliptic.P384())
	ec521x, ec521y, _ := newEC2(t, elliptic.P521())
	mldsaPub, _ := newMLDSA44(t)

	okpx, _ := newEd25519(t)
	tests := []struct {
		name    string
		k       *Key
		want    crypto.PublicKey
		wantErr string
	}{
		{
			"CurveEd25519", &Key{
				Type: KeyTypeOKP,
				Params: map[any]any{
					KeyLabelOKPCurve: CurveEd25519,
					KeyLabelOKPX:     okpx,
				},
			},
			ed25519.PublicKey(okpx),
			"",
		}, {
			"CurveP256", &Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
					KeyLabelEC2X:     ec256x,
					KeyLabelEC2Y:     ec256y,
				},
			},
			mustECDSAPublicKey(t, elliptic.P256(), ec256x, ec256y),
			"",
		}, {
			"CurveP256 point not on curve", &Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
					KeyLabelEC2X:     mustHexToBytes("30a0424cd21c2944838a2d75c92b37e76ea20d9f00893a3b4eee8a3c0ab1ec3e"),
					KeyLabelEC2Y:     mustHexToBytes("e04b65e92456d9888b52b379bdfbd51ee869ef1f0fc65b6659695b6cce081723"),
				},
			},
			nil,
			"invalid public key: P256 point not on curve",
		}, {
			"CurveP384", &Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP384,
					KeyLabelEC2X:     ec384x,
					KeyLabelEC2Y:     ec384y,
				},
			},
			mustECDSAPublicKey(t, elliptic.P384(), ec384x, ec384y),
			"",
		}, {
			"CurveP521", &Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP521,
					KeyLabelEC2X:     ec521x,
					KeyLabelEC2Y:     ec521y,
				},
			},
			mustECDSAPublicKey(t, elliptic.P521(), ec521x, ec521y),
			"",
		}, {
			"unknown key type", &Key{
				Type: KeyType(42),
			},
			nil,
			`unexpected key type "unknown key type value 42"`,
		}, {
			"invalid key type", &Key{
				Type: KeyTypeReserved,
			},
			nil,
			`invalid key: kty value 0`,
		}, {
			"OKP missing X", &Key{
				Type: KeyTypeOKP,
				Params: map[any]any{
					KeyLabelOKPCurve: CurveEd25519,
				},
			},
			nil,
			ErrOKPNoPub.Error(),
		}, {
			"OKP unknown curve", &Key{
				Type: KeyTypeOKP,
				Params: map[any]any{
					KeyLabelOKPCurve: 70,
					KeyLabelOKPX:     okpx,
				},
			},
			nil,
			`unsupported curve "unknown curve value 70" for key type OKP`,
		}, {
			"EC2 missing X", &Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
					KeyLabelEC2Y:     ec256y,
				},
			},
			nil,
			ErrEC2NoPub.Error(),
		}, {
			"EC2 missing Y", &Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: CurveP256,
					KeyLabelEC2X:     ec256x,
				},
			},
			nil,
			ErrEC2NoPub.Error(),
		}, {
			"EC2 unknown curve", &Key{
				Type: KeyTypeEC2,
				Params: map[any]any{
					KeyLabelEC2Curve: 70,
					KeyLabelEC2X:     ec256x,
					KeyLabelEC2Y:     ec256y,
				},
			},
			nil,
			`unsupported curve "unknown curve value 70" for key type EC2`,
		}, {
			"ML-DSA-44", &Key{
				Type:      KeyTypeAKP,
				Algorithm: AlgorithmMLDSA44,
				Params: map[any]any{
					KeyLabelAKPPub: mldsaPub,
				},
			},
			mustMLDSAPublicKey(t, mldsa.MLDSA44(), mldsaPub), "",
		}, {
			"ML-DSA-44 wrong algorithm", &Key{
				Type:      KeyTypeAKP,
				Algorithm: AlgorithmMLDSA65,
				Params: map[any]any{
					KeyLabelAKPPub: mldsaPub,
				},
			},
			nil, "invalid public key",
		}, {
			"ML-DSA-44 wrong key length", &Key{
				Type:      KeyTypeAKP,
				Algorithm: AlgorithmMLDSA44,
				Params: map[any]any{
					KeyLabelAKPPub: mldsaPub[:45],
				},
			},
			nil, "invalid public key",
		}, {
			"ML-DSA-44 missing pub", &Key{
				Type:      KeyTypeAKP,
				Algorithm: AlgorithmMLDSA44,
				Params:    map[any]any{},
			},
			nil, "invalid key: required parameters missing",
		}, {
			"ML-DSA-44 missing algorithm", &Key{
				Type: KeyTypeAKP,
				Params: map[any]any{
					KeyLabelAKPPub: mldsaPub,
				},
			},
			nil, "invalid algorithm",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := tt.k.PublicKey()
			if (err != nil && err.Error() != tt.wantErr) || (err == nil && tt.wantErr != "") {
				t.Errorf("Key.PublicKey() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Key.PublicKey() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestKeyType_String(t *testing.T) {
	tests := []struct {
		kt   KeyType
		want string
	}{
		{KeyTypeReserved, "Reserved"},
		{KeyTypeOKP, "OKP"},
		{KeyTypeEC2, "EC2"},
		{KeyTypeSymmetric, "Symmetric"},
		{KeyTypeAKP, "AKP"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := tt.kt.String(); got != tt.want {
				t.Errorf("KeyType.String() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCurve_String(t *testing.T) {
	tests := []struct {
		kt   Curve
		want string
	}{
		{CurveP256, "P-256"},
		{CurveP384, "P-384"},
		{CurveP521, "P-521"},
		{CurveX25519, "X25519"},
		{CurveX448, "X448"},
		{CurveEd25519, "Ed25519"},
		{CurveEd448, "Ed448"},
		{CurveReserved, "Reserved"},
	}
	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			if got := tt.kt.String(); got != tt.want {
				t.Errorf("Curve.String() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestKeyOpFromString(t *testing.T) {
	tests := []struct {
		val   string
		want  KeyOp
		want1 bool
	}{
		{"sign", KeyOpSign, true},
		{"verify", KeyOpVerify, true},
		{"encrypt", KeyOpEncrypt, true},
		{"decrypt", KeyOpDecrypt, true},
		{"wrapKey", KeyOpWrapKey, true},
		{"unwrapKey", KeyOpUnwrapKey, true},
		{"deriveKey", KeyOpDeriveKey, true},
		{"deriveBits", KeyOpDeriveBits, true},
		{"", KeyOp(0), false},
		{"foo", KeyOp(0), false},
	}
	for _, tt := range tests {
		t.Run(tt.val, func(t *testing.T) {
			got, got1 := KeyOpFromString(tt.val)
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("KeyOpFromString() got = %v, want %v", got, tt.want)
			}
			if got1 != tt.want1 {
				t.Errorf("KeyOpFromString() got1 = %v, want %v", got1, tt.want1)
			}
		})
	}
}

func mustHexToBytes(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

func newEd25519(t *testing.T) (x, d []byte) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv[:32]
}

func newEC2(t *testing.T, crv elliptic.Curve) (x, y, d []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(crv, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	point, err := priv.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	d, err = priv.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	x, y = splitUncompressedPoint(point)
	return x, y, d
}

func newMLDSA44(t *testing.T) (pub, priv []byte) {
	t.Helper()
	privKey, err := mldsa.GenerateKey(mldsa.MLDSA44())
	if err != nil {
		t.Fatal(err)
	}

	return privKey.PublicKey().Bytes(), privKey.Bytes()
}

func mustECDSAPublicKey(t *testing.T, crv elliptic.Curve, x, y []byte) *ecdsa.PublicKey {
	t.Helper()
	pub, err := ecdsa.ParseUncompressedPublicKey(crv, uncompressedPoint(x, y))
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func mustECDSAPrivateKey(t *testing.T, crv elliptic.Curve, d []byte) *ecdsa.PrivateKey {
	t.Helper()
	priv, err := ecdsa.ParseRawPrivateKey(crv, d)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func mustMLDSAPublicKey(t *testing.T, params mldsa.Parameters, pub []byte) *mldsa.PublicKey {
	t.Helper()
	pubKey, err := mldsa.NewPublicKey(params, pub)
	if err != nil {
		t.Fatal(err)
	}
	return pubKey
}

func mustMLDSAPrivateKey(t *testing.T, params mldsa.Parameters, priv []byte) *mldsa.PrivateKey {
	t.Helper()
	privKey, err := mldsa.NewPrivateKey(params, priv)
	if err != nil {
		t.Fatal(err)
	}

	return privKey
}
