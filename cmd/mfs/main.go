// Command mfs é o CLI do mini sistema de arquivos. Só faz parse dos
// argumentos e chama o pacote de operações.
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"mfs/internal/contenedor"
	"mfs/internal/operacoes"
)

const usage = `mfs — mini sistema de arquivos guardado em um único arquivo

Uso:
  mfs criar <contêiner> [--blocos N] [--forcar]
  mfs adicionar <contêiner> <arquivo-local> <caminho-no-contêiner> [--substituir]
  mfs listar <contêiner>
  mfs extrair <contêiner> <caminho-no-contêiner> <arquivo-local>
  mfs remover <contêiner> <caminho-no-contêiner>
  mfs verificar <contêiner>
  mfs reparar <contêiner>
`

func main() {
	os.Exit(run(os.Args[1:]))
}

// resolverSenha define a senha do contêiner criptografado: primeiro a
// variável de ambiente MFS_SENHA e, se o contêiner exigir e ela estiver
// vazia, um prompt no terminal. Nunca aceita senha como argumento de linha
// de comando (apareceria no histórico e no processo).
//
// O prompt lê o terminal sem ocultar a digitação (sem dependência externa,
// só biblioteca padrão); quem precisar de sigilo usa MFS_SENHA.
func resolverSenha(caminho string) {
	if os.Getenv("MFS_SENHA") != "" {
		contenedor.Senha = os.Getenv("MFS_SENHA")
		return
	}
	if !contenedor.PrecisaSenha(caminho) {
		return
	}
	// sem terminal (script, CI, pipe) não há quem digite: segue sem senha e a
	// abertura falha na hora, em vez de ficar esperando entrada
	if st, err := os.Stdin.Stat(); err != nil || st.Mode()&os.ModeCharDevice == 0 {
		return
	}
	fmt.Fprint(os.Stderr, "senha do contêiner: ")
	line, err := bufio.NewReader(os.Stdin).ReadString('\n')
	if err != nil && err != io.EOF {
		return
	}
	contenedor.Senha = strings.TrimSpace(line)
}

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	cmd, rest := args[0], args[1:]
	switch cmd {
	case "criar":
		fs := newFlagSet(cmd)
		blocos := fs.Uint64("blocos", 256, "quantidade total de blocos do contêiner")
		forcar := fs.Bool("forcar", false, "sobrescreve contêiner existente")
		if fs.Parse(reordenarFlags(fs, rest)) != nil || len(fs.Args()) != 1 {
			fmt.Fprintln(os.Stderr, "uso: mfs criar <contêiner>")
			return 2
		}
		contenedor.Senha = os.Getenv("MFS_SENHA") // criar nunca pergunta
		if err := operacoes.Create(fs.Arg(0), *blocos, *forcar); err != nil {
			fail(err)
			return 1
		}
		fmt.Printf("contêiner criado: %s (%d blocos)\n", fs.Arg(0), *blocos)
	case "adicionar":
		fs := newFlagSet(cmd)
		substituir := fs.Bool("substituir", false, "substitui caminho existente e libera os blocos antigos")
		if fs.Parse(reordenarFlags(fs, rest)) != nil || len(fs.Args()) != 3 {
			fmt.Fprintln(os.Stderr, "uso: mfs adicionar <contêiner> <arquivo-local> <caminho-no-contêiner>")
			return 2
		}
		resolverSenha(fs.Arg(0))
		if err := operacoes.Add(fs.Arg(0), fs.Arg(1), fs.Arg(2), *substituir); err != nil {
			fail(err)
			return 1
		}
		fmt.Printf("adicionado: %s\n", fs.Arg(2))
	case "listar":
		fs := newFlagSet(cmd)
		if fs.Parse(reordenarFlags(fs, rest)) != nil || len(fs.Args()) != 1 {
			fmt.Fprintln(os.Stderr, "uso: mfs listar <contêiner>")
			return 2
		}
		resolverSenha(fs.Arg(0))
		if err := operacoes.List(fs.Arg(0), os.Stdout); err != nil {
			fail(err)
			return 1
		}
	case "extrair":
		fs := newFlagSet(cmd)
		if fs.Parse(reordenarFlags(fs, rest)) != nil || len(fs.Args()) != 3 {
			fmt.Fprintln(os.Stderr, "uso: mfs extrair <contêiner> <caminho-no-contêiner> <arquivo-local>")
			return 2
		}
		resolverSenha(fs.Arg(0))
		if err := operacoes.Extract(fs.Arg(0), fs.Arg(1), fs.Arg(2)); err != nil {
			fail(err)
			return 1
		}
		fmt.Printf("extraído: %s -> %s\n", fs.Arg(1), fs.Arg(2))
	case "remover":
		fs := newFlagSet(cmd)
		if fs.Parse(reordenarFlags(fs, rest)) != nil || len(fs.Args()) != 2 {
			fmt.Fprintln(os.Stderr, "uso: mfs remover <contêiner> <caminho-no-contêiner>")
			return 2
		}
		resolverSenha(fs.Arg(0))
		if err := operacoes.Remove(fs.Arg(0), fs.Arg(1)); err != nil {
			fail(err)
			return 1
		}
		fmt.Printf("removido: %s\n", fs.Arg(1))
	case "verificar":
		fs := newFlagSet(cmd)
		if fs.Parse(reordenarFlags(fs, rest)) != nil || len(fs.Args()) != 1 {
			fmt.Fprintln(os.Stderr, "uso: mfs verificar <contêiner>")
			return 2
		}
		resolverSenha(fs.Arg(0))
		problems, err := operacoes.Verify(fs.Arg(0))
		if err != nil {
			fail(err)
			return 1
		}
		if len(problems) == 0 {
			fmt.Println("contêiner íntegro")
			return 0
		}
		for _, p := range problems {
			fmt.Println("problema:", p)
		}
		return 1
	case "reparar":
		fs := newFlagSet(cmd)
		if fs.Parse(reordenarFlags(fs, rest)) != nil || len(fs.Args()) != 1 {
			fmt.Fprintln(os.Stderr, "uso: mfs reparar <contêiner>")
			return 2
		}
		resolverSenha(fs.Arg(0))
		warnings, err := operacoes.Repair(fs.Arg(0))
		if err != nil {
			fail(err)
			return 1
		}
		if len(warnings) == 0 {
			fmt.Println("contêiner reparado, sem avisos")
			return 0
		}
		for _, w := range warnings {
			fmt.Println("aviso:", w)
		}
		return 0
	default:
		fmt.Fprintf(os.Stderr, "comando desconhecido: %s\n%s", cmd, usage)
		return 2
	}
	return 0
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return fs
}

// reordenarFlags move as flags (e seus valores) para antes dos argumentos
// posicionais. O pacote flag para de interpretar no primeiro posicional, e o
// uso do mfs aceita flags depois deles: "mfs criar dados.mfs --blocos 512".
func reordenarFlags(fs *flag.FlagSet, args []string) []string {
	type boolFlag interface{ IsBoolFlag() bool }
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		if strings.HasPrefix(a, "-") && a != "-" && a != "--" {
			flags = append(flags, a)
			f := fs.Lookup(strings.TrimLeft(a, "-"))
			// flag de valor separado: consome o token seguinte
			if f != nil && !strings.Contains(a, "=") {
				if bv, ok := f.Value.(boolFlag); !ok || !bv.IsBoolFlag() {
					if i+1 < len(args) {
						i++
						flags = append(flags, args[i])
					}
				}
			}
		} else {
			pos = append(pos, a)
		}
	}
	return append(flags, pos...)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "mfs:", err)
}
