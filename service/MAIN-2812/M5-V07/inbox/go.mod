module ultratel.local/chat/m5inbox

go 1.23.0

require (
	ultratel.local/chat v0.0.0
	ultratel.local/chat/m5delivery v0.0.0
	ultratel.local/chat/m5runtime v0.0.0
)

replace ultratel.local/chat => ../../server

replace ultratel.local/chat/m5delivery => ../../M5-V06/delivery

replace ultratel.local/chat/m5runtime => ../../M5-V05/runtime
