package main

import (
	"log"

	"github.com/disfelz/unblock/app"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
)

func main() {
	backend, startup := app.New()
	if err := wails.Run(&options.App{
		Title: "UNBLOCK", Width: 560, Height: 680, MinWidth: 430, MinHeight: 540,
		BackgroundColour: options.NewRGB(16, 18, 26),
		AssetServer:      &assetserver.Options{Assets: assets},
		OnStartup:        startup, Bind: []any{backend},
		Windows: &windows.Options{Theme: windows.Dark},
	}); err != nil {
		log.Fatal(err)
	}
}
