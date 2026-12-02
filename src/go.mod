module gsnishaper

go 1.27

require (
	github.com/SnishaperTeam/snishaper-core v0.0.0
	github.com/miekg/dns v1.1.73
	golang.org/x/sys v0.50.0
)

require golang.org/x/net v0.60.0 // indirect

replace github.com/SnishaperTeam/snishaper-core => ../third_party/snishaper-core
