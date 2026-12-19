module github.com/mohamed-faraji/potgw

go 1.22.0

require (
	github.com/hyperledger/fabric-gateway v1.7.1
	google.golang.org/grpc v1.69.2
)

require (
	github.com/hyperledger/fabric-protos-go-apiv2 v0.3.4 // indirect
	github.com/miekg/pkcs11 v1.1.1 // indirect
	golang.org/x/crypto v0.31.0 // indirect
	golang.org/x/net v0.33.0 // indirect
	golang.org/x/sys v0.28.0 // indirect
	golang.org/x/text v0.21.0 // indirect
	google.golang.org/genproto/googleapis/rpc v0.0.0-20241015192408-796eee8c2d53 // indirect
	google.golang.org/protobuf v1.36.0 // indirect
)

replace (
	golang.org/x/crypto => github.com/golang/crypto v0.31.0
	golang.org/x/net => github.com/golang/net v0.33.0
	golang.org/x/sys => github.com/golang/sys v0.28.0
	golang.org/x/text => github.com/golang/text v0.21.0
	google.golang.org/genproto/googleapis/rpc => github.com/googleapis/go-genproto/googleapis/rpc v0.0.0-20241015192408-796eee8c2d53
	google.golang.org/grpc => github.com/grpc/grpc-go v1.69.2
	google.golang.org/protobuf => github.com/protocolbuffers/protobuf-go v1.36.0
	gopkg.in/yaml.v3 => github.com/go-yaml/yaml/v3 v3.0.1
)
