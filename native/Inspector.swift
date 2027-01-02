import AppKit
import SwiftUI
import CryptoKit
import UniformTypeIdentifiers

let appName = "JMC Privacy Inspector"
let version = Bundle.main.object(forInfoDictionaryKey:"CFBundleShortVersionString") as? String ?? "1.6.0"

enum Language: String, CaseIterable {
    case fr, en
    func text(_ french: String, _ english: String) -> String { self == .fr ? french : english }
}

struct Report: Decodable {
    let fr: String
    let en: String
    let partial: Int
    let version: String

    static func sample() throws -> Report {
        func sampleText(_ lang: String) throws -> String {
            guard let url = Bundle.main.url(forResource:"Example-" + lang,withExtension:"txt") else {
                throw CheckError.unavailable
            }
            return try String(contentsOf:url,encoding:.utf8)
        }
        return try Report(fr: sampleText("fr"), en: sampleText("en"), partial: 1,
                          version: Bundle.main.object(forInfoDictionaryKey:"CFBundleShortVersionString") as? String ?? "")
    }
}
enum CheckError: Error { case unavailable, changed, failed, save }

struct Engine {
    static func prepare(resources: Bool, logs: Bool) throws -> Process {
        guard let script = Bundle.main.url(forResource:"Inspector",withExtension:"pl"),
              let digest = Bundle.main.object(forInfoDictionaryKey:"InspectorSHA256") as? String,
              FileManager.default.isExecutableFile(atPath:"/usr/bin/perl") else { throw CheckError.unavailable }
        let bytes = try Data(contentsOf:script)
        guard SHA256.hash(data:bytes).map({String(format:"%02x",$0)}).joined() == digest else {
            throw CheckError.changed
        }
        let child = Process()
        child.executableURL = URL(fileURLWithPath:"/usr/bin/perl")
        child.arguments = ["-T",script.path,"--app-output","--lang","en"] +
            (resources ? ["--resources"] : []) + (logs ? ["--log-db"] : [])
        child.environment = ["PATH":"/usr/bin:/bin:/usr/sbin:/sbin","LANG":"C","HOME":"/var/empty"]
        child.currentDirectoryURL = URL(fileURLWithPath:"/")
        child.qualityOfService = .utility
        child.standardInput = FileHandle.nullDevice
        child.standardError = FileHandle.nullDevice
        return child
    }

    static func decode(_ data: Data) throws -> Report {
        guard data.count <= 4_194_304, let report = try? JSONDecoder().decode(Report.self, from:data),
              report.version == version, [0,1].contains(report.partial),
              report.fr.hasPrefix(appName), report.en.hasPrefix(appName) else { throw CheckError.failed }
        return report
    }

    static func save(_ text: String, at url: URL) throws {
        guard url.isFileURL else { throw CheckError.save }
        let fd = open(url.path, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0o600)
        guard fd >= 0 else { throw CheckError.save }
        let file = FileHandle(fileDescriptor:fd,closeOnDealloc:true)
        try file.write(contentsOf:Data(text.utf8))
        try file.close()
    }
}

@MainActor final class Session: ObservableObject {
    @Published var language: Language = Locale.preferredLanguages.first?.hasPrefix("fr") == true ? .fr : .en
    @Published var resources = false
    @Published var logs = false
    @Published var busy = false
    @Published var report: Report?
    @Published var example = false
    @Published var error: CheckError?
    @Published var saved = false
    var child: Process?
    var text: String { guard let r = report else { return "" }; return language.text(r.fr,r.en) }

    func showExample() {
        guard !busy else {return}
        do { let r = try Report.sample(); example = true; report = r }
        catch { self.error = .unavailable }
    }
    func reset() { report = nil; example = false; saved = false; error = nil }
    func scan() {
        guard !busy else {return}
        reset()
        do {
            let process = try Engine.prepare(resources:resources,logs:logs)
            let pipe = Pipe()
            process.standardOutput = pipe
            try process.run()
            child = process
            busy = true
            DispatchQueue.global(qos:.utility).async { [weak self] in
                let data = pipe.fileHandleForReading.readDataToEndOfFile()
                process.waitUntilExit()
                let result = process.terminationStatus == 0 ? try? Engine.decode(data) : nil
                DispatchQueue.main.async {
                    guard let model = self, model.child === process else {return}
                    model.child = nil
                    model.busy = false
                    if let result { model.report = result } else { model.error = .failed }
                }
            }
        } catch { self.error = (error as? CheckError) ?? .unavailable }
    }
    func cancel() {
        let running = child
        child = nil
        if let running, running.isRunning { running.terminate() }
        busy = false
    }
    func exportReport() {
        guard report != nil, !example else {return}
        let panel = NSSavePanel()
        panel.allowedContentTypes = [.plainText]
        panel.nameFieldStringValue = "JMC-Privacy-Inspector-" + String(Int(Date().timeIntervalSince1970)) + ".txt"
        panel.message = language.text("Choisissez un nouveau nom et un dossier privé. Un dossier synchronisé peut partager ce rapport.",
            "Choose a new name and a private folder. A synced folder may share this report.")
        guard panel.runModal() == .OK, let url = panel.url else { return }
        do { try Engine.save(text,at:url); saved = true } catch { self.error = .save }
    }
}

struct Item: View {
    let glyph:String
    let title:String
    let detail:String
    var body: some View {
        HStack(alignment:.top,spacing:14) {
            Image(systemName:glyph).font(.system(size:18,weight:.medium))
                .foregroundStyle(Color.accentColor).frame(width:26,height:24).accessibilityHidden(true)
            VStack(alignment:.leading,spacing:4) {
                Text(title).font(.body.weight(.semibold))
                Text(detail).foregroundStyle(Color.primary.opacity(0.74)).fixedSize(horizontal:false,vertical:true)
            }
        }.frame(maxWidth:.infinity,alignment:.leading).padding(.vertical,12)
    }
}

struct Choice: View {
    let title: String
    let detail: String
    @Binding var on: Bool
    var body: some View {
        Toggle(isOn:$on) {
            VStack(alignment:.leading,spacing:4) {
                Text(title).font(.body.weight(.semibold))
                Text(detail).foregroundStyle(Color.primary.opacity(0.74)).fixedSize(horizontal:false,vertical:true)
            }.frame(maxWidth:.infinity,alignment:.leading)
        }.toggleStyle(.switch).padding(.vertical,12)
    }
}

struct ReportView: View {
    @ObservedObject var model: Session
    var body: some View {
        let t = model.language.text
        let parts = model.text.components(separatedBy:"\n\n")
        ScrollViewReader { reader in
            VStack(spacing:0) {
                HStack(spacing:12) {
                    Image(systemName:model.example ? "doc.text.magnifyingglass" : "doc.text")
                        .foregroundStyle(Color.accentColor).font(.title2)
                    Text(model.example ? t("Exemple fictif","Sample report") : t("Votre rapport","Your report")).font(.title2.bold())
                    Spacer()
                    Button(t("Portée et limites","Scope and limitations")) {
                        reader.scrollTo(parts.count-1,anchor:.bottom)
                    }.controlSize(.large)
                }.padding(.horizontal,28).padding(.vertical,16)
                Divider()
                ScrollView {
                    VStack(alignment:.leading,spacing:16) {
                        if model.example {
                            Label(t("Données fictives. Votre Mac n’a pas été analysé.","Fictional data. Your Mac was not scanned."),systemImage:"info.circle")
                            .font(.headline)
                        }
                        ForEach(Array(parts.enumerated()),id:\.offset) { i,part in
                            if !model.example || i != 0 {
                                let lines = part.split(separator:"\n",maxSplits:1)
                                VStack(alignment:.leading,spacing:8) {
                                    Text(String(lines.first ?? "")).font(.headline)
                                    if lines.count>1 {
                                        Text(String(lines[1])).lineSpacing(4).fixedSize(horizontal:false,vertical:true)
                                    }
                                }.frame(maxWidth:.infinity,alignment:.leading).textSelection(.enabled).id(i)
                                if i != parts.count-1 {Divider()}
                            }
                        }
                    }.frame(maxWidth:.infinity,alignment:.leading).padding(28)
                }.background(Color(nsColor:.textBackgroundColor))
            }
        }
    }
}
struct MainButton: ButtonStyle {
    func makeBody(configuration:Configuration) -> some View {
        configuration.label.font(.body.weight(.semibold))
            .foregroundStyle(.white).padding(.horizontal,18).frame(minHeight:36)
            .background(Color(red:0.02,green:0.39,blue:0.36).opacity(configuration.isPressed ? 0.78 : 1),
                        in:Capsule()).contentShape(Capsule())
    }
}

struct Inspector: View {
    @ObservedObject var model: Session
    @Environment(\.colorScheme) var scheme
    var tint: Color { scheme == .dark ? Color(red:0.23,green:0.83,blue:0.72) : Color(red:0.02,green:0.39,blue:0.36) }
    var body: some View {
        let t = model.language.text
        VStack(spacing:0) {
            HStack(spacing:12) {
                Image(nsImage:NSApp.applicationIconImage).resizable().frame(width:48,height:48).accessibilityHidden(true)
                VStack(alignment:.leading,spacing:3) {
                    Text(appName).font(.system(size:18,weight:.semibold,design:.rounded))
                    Text("v"+version+"   ·   Jean-Michel Cambot").foregroundStyle(Color.primary.opacity(0.74)).font(.callout)
                }
                Spacer(minLength:12)
                Picker(t("Langue","Language"),selection:$model.language) {
                    Text("Français").tag(Language.fr)
                    Text("English").tag(Language.en)
                }.labelsHidden().pickerStyle(.segmented).frame(width:164).controlSize(.large)
            }.padding(.horizontal,24).padding(.vertical,12)
            Divider()
            if model.busy {
                VStack(spacing:18) {
                    ProgressView().controlSize(.large)
                    Text(t("Diagnostic en cours","Checking local records")).font(.title2.bold())
                    Text(t("Les caches volumineux peuvent prendre quelques minutes. Vous pouvez refuser les demandes d’accès de macOS.",
                        "Large caches may take a few minutes. You can decline macOS access requests."))
                        .multilineTextAlignment(.center).foregroundStyle(Color.primary.opacity(0.74)).frame(maxWidth:430)
                }.padding(24).frame(maxWidth:.infinity,maxHeight:.infinity)
            } else if model.report != nil {
                ReportView(model:model)
            } else {
                ScrollView {
                    VStack(alignment:.leading,spacing:18) {
                        VStack(alignment:.leading,spacing:6) {
                            Text(t("Diagnostic de confidentialité","Privacy check")).font(.system(size:25,weight:.bold))
                            Text(t("Examinez les traces locales de Claude et de Codex sur ce Mac.",
                                "Review local Claude and Codex records on this Mac.")).foregroundStyle(Color.primary.opacity(0.74))
                        }
                        VStack(spacing:0) {
                            Item(glyph:"macwindow",title:t("Applications et navigateurs","Apps and browsers"),
                                 detail:t("Claude Desktop, historique et caches web ciblés.","Claude Desktop, selected browsing history and web caches."))
                            Divider()
                            Item(glyph:"doc.text.magnifyingglass",title:t("Journaux et réglages Codex","Codex logs and settings"),
                                 detail:t("Déclarations MCP, importations et métadonnées Git. Vos projets restent fermés.",
                                          "MCP entries, import checks and Git metadata. Your projects stay unopened."))
                        }.block()
                        VStack(alignment:.leading,spacing:8) {
                            Text(t("Contrôles facultatifs","Optional checks")).font(.headline)
                            VStack(spacing:0) {
                                Choice(title:t("Ressources des applications","Application resources"),
                                    detail:t("Cherche des termes dans Claude, ChatGPT et Codex, sans exécuter ces fichiers.",
                                             "Search selected Claude, ChatGPT and Codex files for terms without running them."),on:$model.resources)
                                Divider()
                                Choice(title:t("Base de journaux Codex","Codex log database"),
                                    detail:t("Compte certaines entrées. Les archives de conversations sont exclues.",
                                             "Count selected entries. Conversation archives are excluded."),on:$model.logs)
                            }.block()
                        }
                        Label(t("Vous pouvez refuser les demandes d’accès de macOS. Le rapport précisera alors les limites du contrôle.",
                              "You can decline macOS access requests. The report will note any limits on coverage."),systemImage:"info.circle")
                            .foregroundStyle(Color.primary.opacity(0.74)).font(.callout).fixedSize(horizontal:false,vertical:true)
                    }.padding(.horizontal,28).padding(.vertical,22).frame(maxWidth:880)
                }.frame(maxWidth:.infinity,maxHeight:.infinity)
                    .background(LinearGradient(colors:[tint.opacity(0.08),Color.primary.opacity(0.025)], startPoint:.topLeading,endPoint:.bottomTrailing))
            }
            Divider()
            HStack(spacing:12) {
                if model.busy {
                    Label(t("Lecture seule · Aucun envoi","Read-only · No uploads"),systemImage:"lock")
                    Spacer()
                    Button(t("Arrêter","Stop")) { model.cancel() }.keyboardShortcut(.cancelAction)
                } else if model.report != nil {
                    Button(t("Retour","Back")) { model.reset() }.keyboardShortcut(.cancelAction)
                    Spacer()
                    if !model.example {
                        if model.saved { Label(t("Enregistré","Saved"),systemImage:"checkmark.circle") }
                        Button(t("Enregistrer…","Save…")) { model.exportReport() }
                            .buttonStyle(MainButton()).keyboardShortcut("s")
                    }
                } else {
                    Label(t("Lecture seule · Aucun envoi","Read-only · No uploads"),systemImage:"lock.fill").foregroundStyle(tint)
                        .font(.body.weight(.medium))
                    Spacer(minLength:4)
                    Button(t("Voir un exemple","View sample")) { model.showExample() }
                    Button(t("Lancer le diagnostic","Run check")) { model.scan() }
                        .buttonStyle(MainButton()).keyboardShortcut(.defaultAction)
                }
            }.controlSize(.large).padding(.horizontal,24).padding(.vertical,16)
        }
        .background(Color(nsColor:.windowBackgroundColor))
        .frame(minWidth:620,minHeight:520)
        .tint(tint).accentColor(tint)
        .alert(t("JMC Privacy Inspector","JMC Privacy Inspector"),isPresented:Binding(
            get:{model.error != nil},set:{if !$0 { model.error = nil }})) {
            Button("OK") {model.error=nil}
        } message:{
            switch model.error {
            case .save: Text(t("Échec de l’enregistrement. Choisissez un nouveau nom dans un dossier accessible.",
                               "Could not save. Choose a new name in a writable folder."))
            case .unavailable,.changed: Text(t("Ressource absente ou modifiée. Vérifiez la copie de l’application et la présence de Perl.",
                                               "A resource is missing or changed. Check your copy of the app and that Perl is available."))
            default: Text(t("Le diagnostic a été interrompu. Aucun résultat exploitable.",
                            "The check was interrupted. No usable results."))
            }
        }
        .onDisappear {model.cancel()}
    }
}
extension View {
    func block() -> some View {
        self.padding(.horizontal,16).background(Color(nsColor:.controlBackgroundColor),in:RoundedRectangle(cornerRadius:12))
            .overlay(RoundedRectangle(cornerRadius:12).stroke(Color(nsColor:.separatorColor),lineWidth:0.7))
    }
}

#if !PREVIEW
@MainActor final class Delegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender:NSApplication) -> Bool { true }
}
@main struct InspectorApp: App {
    @NSApplicationDelegateAdaptor(Delegate.self) var delegate
    @StateObject private var model = Session()
    var body: some Scene {
        Window(appName,id:"main") {
            Inspector(model:model)
                .onReceive(NotificationCenter.default.publisher(for:NSApplication.willTerminateNotification)) { _ in
                    model.cancel()
                }
        }.defaultSize(width:750,height:610).windowResizability(.contentMinSize).windowStyle(.hiddenTitleBar)
        .commands {
            CommandGroup(replacing:.newItem) {}
            CommandGroup(replacing:.saveItem) {}
        }
    }
}
#else
@main struct Preview {
    @MainActor static func main() throws {
        let app = NSApplication.shared
        app.setActivationPolicy(.prohibited)
        let dir = URL(fileURLWithPath:CommandLine.arguments[1])
        let proc = try Engine.prepare(resources:true,logs:true)
        precondition(proc.arguments?.suffix(2) == ["--resources","--log-db"])
        let target = dir.appendingPathComponent("private-test.txt")
        try Engine.save("synthetic",at:target)
        do { try Engine.save("replacement",at:target); fatalError() } catch CheckError.save {}
        let original = try Data(contentsOf:target)
        precondition(original==Data("synthetic".utf8))
        let help = try Engine.prepare(resources:false,logs:false)
        help.arguments=["-T",help.arguments![1],"--lang","fr","--aide"]
        let helpOut=Pipe()
        help.standardOutput=helpOut
        try help.run()
        let helpData=helpOut.fileHandleForReading.readDataToEndOfFile()
        help.waitUntilExit()
        precondition(help.terminationStatus==0 && String(decoding:helpData,as:UTF8.self).contains("Utilisation"))
        if CommandLine.arguments.count>2 {
            let input=try Data(contentsOf:URL(fileURLWithPath:CommandLine.arguments[2]))
            let r=try Engine.decode(input)
            precondition(r.fr.contains("PORTÉE") && r.en.contains("SCOPE"))
        }
        for (lang,view,w,h,dark) in [(Language.fr,"Accueil",750,610,false),(.en,"Home",750,610,false),
            (.fr,"Compact",620,520,false),(.en,"Dark",750,610,true),(.fr,"Exemple",750,610,false),
            (.en,"Example",750,610,false),(.fr,"Options",750,610,true),(.en,"Progress",750,610,false),(.fr,"Large",900,760,false)] {
            let model = Session()
            model.language = lang
            if view=="Exemple" || view=="Example" { model.showExample(); precondition(model.example) }
            if view=="Options" { model.resources=true; model.logs=true }
            if view=="Progress" {model.busy=true}
            let host = NSHostingView(rootView:Inspector(model:model).environment(\.colorScheme,dark ? .dark : .light).environment(\.sizeCategory,view=="Large" ? .accessibilityExtraExtraExtraLarge : .large))
            host.appearance = NSAppearance(named:dark ? .darkAqua : .aqua)
            host.frame = NSRect(x:0,y:0,width:w,height:h)
            let window = NSWindow(contentRect:host.frame,styleMask:[.borderless],backing:.buffered,defer:false)
            window.contentView=host
            window.appearance=host.appearance
            window.setContentSize(NSSize(width:w,height:h))
            host.layoutSubtreeIfNeeded()
            RunLoop.main.run(until:Date().addingTimeInterval(0.18))
            window.displayIfNeeded()
            guard let bitmap=host.bitmapImageRepForCachingDisplay(in:host.bounds) else {throw CheckError.failed}
            host.cacheDisplay(in:host.bounds,to:bitmap)
            try bitmap.representation(using:.png,properties:[:])!.write(to:dir.appendingPathComponent(view+".png"))
            print(view,host.bounds)
        }
    }
}
#endif

