package main

import (
	"log"

	"github.com/disfelz/unblock/app"
	"github.com/disfelz/unblock/internal/updater"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
)

func main() {
	if updater.Helper() {
		return
	}
	backend, startup := app.New()
	if err := wails.Run(&options.App{
		Title: "UNBLOCK", Width: 760, Height: 780, MinWidth: 420, MinHeight: 480,
		SingleInstanceLock: &options.SingleInstanceLock{UniqueId: "6c9d74d4-17c5-40f7-a213-76ec2a430d13"},
		BackgroundColour:   options.NewRGB(16, 18, 26),
		AssetServer:        &assetserver.Options{Assets: assets},
		OnStartup:          startup, Bind: []any{backend},
		Windows: &windows.Options{Theme: windows.Dark},
	}); err != nil {
		log.Fatal(err)
	}
}
