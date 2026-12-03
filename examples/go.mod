module github.com/pontivehq/pontive-go/examples

go 1.24.0

replace github.com/pontivehq/pontive-go => ../

require (
	github.com/go-chi/chi/v5 v5.5.0
	github.com/pontivehq/pontive-go v0.0.0-00010101000000-000000000000
)

require github.com/go-jose/go-jose/v4 v4.1.9 // indirect
