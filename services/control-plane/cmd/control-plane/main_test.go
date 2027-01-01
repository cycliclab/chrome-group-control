package main

import "testing"

func TestValidateStartupConfig(t *testing.T) {
	cases := []struct {
		name    string
		cfg     startupConfig
		wantErr bool
	}{
		{
			name:    "dev_mode_allows_empty_db_and_auth",
			cfg:     startupConfig{AllowDevAuth: true},
			wantErr: false,
		},
		{
			name:    "prod_mode_rejects_empty_db",
			cfg:     startupConfig{AllowDevAuth: false, OperatorToken: "tok"},
			wantErr: true,
		},
		{
			name:    "prod_mode_rejects_missing_auth_sources",
			cfg:     startupConfig{AllowDevAuth: false, DatabaseURL: "postgres://cgc:pw@127.0.0.1:5432/cgc"},
			wantErr: true,
		},
		{
			name:    "prod_mode_accepts_db_with_operator_token",
			cfg:     startupConfig{AllowDevAuth: false, DatabaseURL: "postgres://cgc:pw@127.0.0.1:5432/cgc", OperatorToken: "tok"},
			wantErr: false,
		},
		{
			name:    "prod_mode_accepts_db_with_mtls_ca",
			cfg:     startupConfig{AllowDevAuth: false, DatabaseURL: "postgres://cgc:pw@127.0.0.1:5432/cgc", TLSClientCAFile: "/etc/cgc/ca.pem"},
			wantErr: false,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateStartupConfig(tc.cfg)
			if tc.wantErr && err == nil {
				t.Fatalf("expected error for %+v, got nil", tc.cfg)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("expected nil error for %+v, got %v", tc.cfg, err)
			}
		})
	}
}
